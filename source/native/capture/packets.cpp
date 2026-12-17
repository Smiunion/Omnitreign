#include "packets.hpp"
#include <algorithm>
#include <array>
#include <cmath>
#include <deque>
#include <list>
#include <map>
#include <set>
#include <unordered_map>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace omnitreign::capture {
namespace {
unsigned be16(const Bytes &b, size_t p) {
  return unsigned(b[p]) * 256 + b[p + 1];
}
const Bytes marker{1, 30, 0, 0, 0};
size_t frame_size(const Bytes &b, size_t p, NativeFrame::Kind &kind) {
  if (p + 2 > b.size())
    return 0;
  const unsigned flags = b[p + 1], n = b[p] + ((flags & 7) << 8);
  if (n < 2 || p + n > b.size())
    return 0;
  kind = NativeFrame::Kind::plain;
  if (flags & 64) {
    if (n != 14)
      return 0;
    kind = NativeFrame::Kind::control;
  } else if (flags & 128) {
    if (n < 8)
      return 0;
    kind = NativeFrame::Kind::cipher;
  }
  return n;
}
std::pair<std::vector<NativeFrame>, size_t> prefix(const Bytes &b, size_t p) {
  std::vector<NativeFrame> f;
  NativeFrame::Kind kind;
  while (auto n = frame_size(b, p, kind)) {
    f.push_back({kind, Bytes(b.begin() + p, b.begin() + p + n)});
    p += n;
  }
  return {std::move(f), p};
}
bool special(const std::vector<NativeFrame> &f) {
  return std::any_of(f.begin(), f.end(), [](auto &x) {
    return x.kind != NativeFrame::Kind::plain;
  });
}
std::string address(const Bytes &b, size_t p, bool v6) {
  char s[INET6_ADDRSTRLEN]{};
  inet_ntop(v6 ? AF_INET6 : AF_INET, b.data() + p, s, sizeof s);
  return s;
}
bool local(const std::string &s, const std::set<std::string> &ips) {
  return ips.count(s) || s == "::1" || s.rfind("127.", 0) == 0;
}
Direction reverse(Direction d) {
  return d == Direction::inbound    ? Direction::outbound
         : d == Direction::outbound ? Direction::inbound
                                    : d;
}
struct Parsed {
  std::string src, dst, key;
  unsigned protocol = 0, sp = 0, dp = 0, offset = 0;
  bool fragment = false, more = false;
  Bytes body;
};
bool parse(const RawPacket &r, Parsed &o) {
  auto &b = r.bytes;
  size_t p = 0, end = b.size();
  unsigned proto = 0;
  if (r.link_type == 1) {
    if (end < 14)
      return false;
    proto = be16(b, 12);
    p = 14;
    // Match the Ethernet tag types accepted by the Npcap vlan filter.
    while (proto == 0x8100 || proto == 0x88a8 || proto == 0x9100) {
      if (p + 4 > end)
        return false;
      proto = be16(b, p + 2);
      p += 4;
    }
    if (proto != 0x800 && proto != 0x86dd)
      return false;
  } else if (r.link_type == 0 || r.link_type == 108)
    p = 4;
  else if (r.link_type != 101 && r.link_type != 228 && r.link_type != 229)
    return false;
  if (p >= end)
    return false;
  auto start = p;
  if (b[p] >> 4 == 4) {
    if (p + 20 > end)
      return false;
    unsigned h = (b[p] & 15) * 4, n = be16(b, p + 2), fl = be16(b, p + 6);
    if (h < 20 || n < h || p + n > end)
      return false;
    end = p + n;
    o.src = address(b, p + 12, false);
    o.dst = address(b, p + 16, false);
    proto = b[p + 9];
    if (fl & 0x3fff) {
      o.fragment = true;
      o.offset = (fl & 8191) * 8;
      o.more = fl & 8192;
      o.key = o.src + "/" + o.dst + "/" + std::to_string(proto) + "/" +
              std::to_string(be16(b, p + 4));
    }
    p += h;
  } else if (b[p] >> 4 == 6) {
    if (p + 40 > end)
      return false;
    end = p + 40 + be16(b, p + 4);
    if (end > b.size())
      return false;
    o.src = address(b, p + 8, true);
    o.dst = address(b, p + 24, true);
    proto = b[p + 6];
    p += 40;
    for (int i = 0; i < 8; ++i) {
      if (proto == 44) {
        if (p + 8 > end)
          return false;
        unsigned fl = be16(b, p + 2);
        o.fragment = true;
        o.offset = fl & 0xfff8;
        o.more = fl & 1;
        std::string id(reinterpret_cast<const char *>(b.data() + p + 4), 4);
        o.key = o.src + "/" + o.dst + "/" + std::to_string(b[p]) + "/" + id;
        proto = b[p];
        p += 8;
        break;
      }
      if (proto != 0 && proto != 43 && proto != 51 && proto != 60)
        break;
      if (p + 8 > end)
        return false;
      unsigned n = proto == 51 ? (b[p + 1] + 2) * 4 : (b[p + 1] + 1) * 8;
      proto = b[p];
      p += n;
      if (p > end)
        return false;
    }
  } else
    return false;
  (void)start;
  o.protocol = proto;
  if (p > end)
    return false;
  o.body = Bytes(b.begin() + p, b.begin() + end);
  return true;
}
bool udp(Parsed &p) {
  size_t pos = 0;
  unsigned proto = p.protocol;
  for (int i = 0; i < 8; ++i) {
    if (proto == 17) {
      if (pos + 8 > p.body.size())
        return false;
      unsigned n = be16(p.body, pos + 4);
      if (n < 8 || pos + n != p.body.size())
        return false;
      p.sp = be16(p.body, pos);
      p.dp = be16(p.body, pos + 2);
      p.body = Bytes(p.body.begin() + pos + 8, p.body.end());
      return true;
    }
    if ((proto != 0 && proto != 43 && proto != 51 && proto != 60) ||
        pos + 8 > p.body.size())
      return false;
    unsigned n =
        proto == 51 ? (p.body[pos + 1] + 2) * 4 : (p.body[pos + 1] + 1) * 8;
    proto = p.body[pos];
    pos += n;
  }
  return false;
}
std::string bytes_key(const Bytes &b, size_t start = 0) {
  return std::string(reinterpret_cast<const char *>(b.data() + start),
                     b.size() - start);
}
std::string route(const UdpRecord &r) {
  return r.source + "/" + std::to_string(r.source_port) + "/" + r.destination +
         "/" + std::to_string(r.destination_port);
}
} // namespace
bool has_native_records(const Bytes &b) {
  for (auto it = std::search(b.begin(), b.end(), marker.begin(), marker.end());
       it != b.end();
       it = std::search(it + 1, b.end(), marker.begin(), marker.end())) {
    size_t p = size_t(it - b.begin()) + marker.size();
    NativeFrame::Kind kind;
    while (auto n = frame_size(b, p, kind)) {
      if (kind != NativeFrame::Kind::plain)
        return true;
      p += n;
    }
  }
  return false;
}
Bytes native_segment(const Bytes &b, std::vector<NativeFrame> *frames) {
  struct Match {
    size_t a, z;
    std::vector<NativeFrame> f;
  };
  std::vector<Match> full, partial;
  for (auto it = std::search(b.begin(), b.end(), marker.begin(), marker.end());
       it != b.end();
       it = std::search(it + 1, b.end(), marker.begin(), marker.end())) {
    size_t a = it - b.begin();
    auto [f, z] = prefix(b, a + 5);
    if (f.empty())
      continue;
    if (z == b.size())
      full.push_back({a, z, std::move(f)});
    else if (special(f))
      partial.push_back({a, z, std::move(f)});
  }
  auto &m = full.empty() ? partial : full;
  if (frames)
    frames->clear();
  if (m.size() != 1)
    return {};
  if (frames)
    *frames = std::move(m[0].f);
  return Bytes(b.begin() + m[0].a, b.begin() + m[0].z);
}
struct PacketProcessor::Impl {
  struct Lru {
    std::list<std::string> order;
    std::unordered_map<std::string, std::list<std::string>::iterator> entries;
    void touch(const std::string &key) {
      auto it = entries.find(key);
      if (it != entries.end()) {
        order.splice(order.end(), order, it->second);
        return;
      }
      order.push_back(key);
      entries[key] = std::prev(order.end());
    }
    std::string pop() {
      auto key = order.front();
      order.pop_front();
      entries.erase(key);
      return key;
    }
  };
  struct Group {
    std::uint64_t completed_input = 0;
    double seen = 0;
    int verdict = -1;
    int end = -1;
    Parsed parsed;
    std::map<unsigned, Bytes> parts;
    std::map<unsigned, bool> flags;
  };
  struct Pending {
    RawPacket raw;
    std::shared_ptr<Group> group;
    bool accepted = false;
    Parsed parsed;
  };
  struct Binding {
    SocketBinding value;
    double seen;
  };
  struct Evidence {
    double when;
    Direction direction;
    unsigned adapter;
    std::string lane, back;
  };
  struct Signature {
    double seen = 0;
    std::map<std::pair<Direction, unsigned>, double> known;
    std::map<std::pair<std::string, unsigned>, std::pair<double, std::string>>
        lanes;
    std::map<std::string, std::string> voted;
  };
  struct Waiting {
    UdpRecord record;
    std::vector<NativeFrame> frames;
    size_t payload_bytes;
    bool unresolved;
  };
  std::set<std::string> ips;
  std::vector<Binding> bindings;
  std::map<std::string, std::shared_ptr<Group>> groups;
  std::deque<Pending> pending;
  std::deque<Waiting> waiting;
  size_t pending_bytes = 0, waiting_bytes = 0;
  uint64_t saved = 0;
  std::unordered_map<std::string, Signature> signatures;
  std::unordered_map<std::string, std::vector<Evidence>> exact;
  std::map<std::string, std::map<std::string, std::pair<double, Direction>>>
      votes;
  Lru signature_order, exact_order, route_order;
  std::map<std::string, Lru> vote_order;
  double watermark = 0, last_now = 0;
  ReplayDatagram replay_datagram;
  Direction socket_direction(const Parsed &p, double now) {
    std::set<Direction> ds;
    for (auto &b : bindings) {
      if (now - b.seen > 5 || b.value.protocol != 17)
        continue;
      auto &v = b.value;
      for (int side = 0; side < 2; ++side) {
        auto &a = side ? p.dst : p.src;
        auto &remote = side ? p.src : p.dst;
        unsigned port = side ? p.dp : p.sp, rport = side ? p.sp : p.dp;
        if (ips.count(a) && port == v.local_port &&
            (v.local_address.empty() || v.local_address == a) &&
            (v.remote_address.empty() ||
             (v.remote_address == remote && v.remote_port == rport)))
          ds.insert(side ? Direction::inbound : Direction::outbound);
      }
    }
    return ds.size() == 1 ? *ds.begin() : Direction::unknown;
  }
  void candidate(const RawPacket &raw, Parsed p, double now) {
    if (replay_datagram) {
      replay_datagram(raw, p.src, p.sp, p.dst, p.dp, p.body);
      return;
    }
    std::vector<NativeFrame> f;
    auto segment = ::omnitreign::capture::native_segment(p.body, &f);
    UdpRecord r;
    r.frame = raw.frame;
    r.epoch = raw.epoch;
    r.interface_id = raw.interface_id;
    r.source = p.src;
    r.destination = p.dst;
    r.source_port = p.sp;
    r.destination_port = p.dp;
    r.native_segment = std::move(segment);
    bool sl = local(p.src, ips), tl = local(p.dst, ips);
    r.direction = sl == tl ? socket_direction(p, now) : Direction::unknown;
    if (r.direction != Direction::unknown)
      r.direction_source = "target_socket_ownership";
    else if (sl != tl) {
      r.direction = sl ? Direction::outbound : Direction::inbound;
      r.direction_source = "local_endpoint";
    }
    bool eligible = sl && tl;
    std::string lane, back;
    if (eligible && r.direction == Direction::unknown) {
      lane = route(r);
      back = r.destination + "/" + std::to_string(r.destination_port) + "/" +
             r.source + "/" + std::to_string(r.source_port);
    }
    for (auto &frame : f) {
      auto key = bytes_key(frame.bytes);
      if (r.direction != Direction::unknown) {
        exact_order.touch(key);
        auto &es = exact[key];
        auto it = std::find_if(es.begin(), es.end(), [&](auto &e) {
          return e.adapter == r.interface_id && e.direction == r.direction;
        });
        if (it != es.end())
          it->when = r.epoch;
        else
          es.push_back({r.epoch, r.direction, r.interface_id, {}, {}});
      }
      if (frame.kind != NativeFrame::Kind::cipher ||
          (!eligible && r.direction == Direction::unknown))
        continue;
      auto sig = bytes_key(frame.bytes, 4);
      signature_order.touch(sig);
      auto &e = signatures[sig];
      if (r.epoch - e.seen > 120)
        e = Signature{};
      e.seen = std::max(e.seen, r.epoch);
      if (r.direction != Direction::unknown)
        e.known[{r.direction, r.interface_id}] = r.epoch;
      else {
        e.lanes[{lane, r.interface_id}] = {r.epoch, back};
        while (e.lanes.size() > 64)
          e.lanes.erase(e.lanes.begin());
      }
      std::set<Direction> known;
      for (auto &[k, stamp] : e.known)
        known.insert(k.first);
      auto unique = known.size() == 1 ? *known.begin() : Direction::unknown;
      auto vote = [&](const std::string &a, const std::string &b, Direction d) {
        route_order.touch(a);
        route_order.touch(b);
        vote_order[a].touch(sig);
        vote_order[b].touch(sig);
        votes[a][sig] = {r.epoch, d};
        votes[b][sig] = {r.epoch, reverse(d)};
        while (votes[a].size() > 32)
          votes[a].erase(vote_order[a].pop());
        while (votes[b].size() > 32)
          votes[b].erase(vote_order[b].pop());
      };
      if (known.size() > 1)
        for (auto &[a, b] : e.voted)
          vote(a, b, Direction::unknown);
      for (auto it = e.lanes.begin(); it != e.lanes.end();) {
        auto &[k, v] = *it;
        if (r.epoch - v.first > 1) {
          it = e.lanes.erase(it);
          continue;
        }
        if (!e.known.empty()) {
          bool close = false;
          if (unique != Direction::unknown)
            for (auto &[authority, stamp] : e.known)
              if (authority.first == unique && authority.second != k.second &&
                  std::abs(stamp - v.first) <= 1)
                close = true;
          vote(k.first, v.second, close ? unique : Direction::unknown);
          if (close) {
            e.voted[k.first] = v.second;
            while (e.voted.size() > 64)
              e.voted.erase(e.voted.begin());
          }
        }
        ++it;
      }
    }
    const bool unresolved = eligible && r.direction == Direction::unknown;
    waiting_bytes += p.body.size();
    waiting.push_back({std::move(r), std::move(f), p.body.size(), unresolved});
    while (signatures.size() > 65536)
      signatures.erase(signature_order.pop());
    while (exact.size() > 65536)
      exact.erase(exact_order.pop());
    while (votes.size() > 1024) {
      auto key = route_order.pop();
      votes.erase(key);
      vote_order.erase(key);
    }
  }
};
PacketProcessor::PacketProcessor(std::vector<std::string> a, ReplayDatagram replay_datagram)
    : impl_(new Impl) {
  impl_->ips.insert(a.begin(), a.end());
  impl_->ips.insert("127.0.0.1");
  impl_->ips.insert("::1");
  impl_->replay_datagram = std::move(replay_datagram);
}
PacketProcessor::~PacketProcessor() = default;
PacketProcessor::PacketProcessor(PacketProcessor &&) noexcept = default;
PacketProcessor &
PacketProcessor::operator=(PacketProcessor &&) noexcept = default;
void PacketProcessor::observe_sockets(const std::vector<SocketBinding> &b,
                                      double now) {
  auto &s = *impl_;
  s.bindings.erase(std::remove_if(s.bindings.begin(), s.bindings.end(),
                                  [&](auto &x) { return now - x.seen > 5; }),
                   s.bindings.end());
  for (auto v : b) {
    auto zone = v.local_address.find('%');
    if (zone != std::string::npos)
      v.local_address.resize(zone);
    if (v.local_address == "0.0.0.0" || v.local_address == "::")
      v.local_address.clear();
    if (!v.local_address.empty())
      s.ips.insert(v.local_address);
    auto it = std::find_if(s.bindings.begin(), s.bindings.end(), [&](auto &x) {
      return x.value.local_address == v.local_address &&
             x.value.local_port == v.local_port &&
             x.value.remote_address == v.remote_address &&
             x.value.remote_port == v.remote_port &&
             x.value.protocol == v.protocol;
    });
    if (it != s.bindings.end())
      it->seen = now;
    else
      s.bindings.push_back({std::move(v), now});
  }
}
PacketBatch PacketProcessor::feed(RawPacket raw, double now) {
  auto &s = *impl_;
  s.watermark = std::max(s.watermark, raw.epoch);
  s.last_now = now;
  Parsed p;
  bool valid = parse(raw, p);
  if (!raw.input_frame)
    raw.input_frame = raw.frame;
  Impl::Pending item{std::move(raw), {}, false, {}};
  if (valid && p.fragment) {
    auto key = std::to_string(item.raw.interface_id) + "/" + p.key;
    auto it = s.groups.find(key);
    std::shared_ptr<Impl::Group> g;
    if (it == s.groups.end()) {
      g = std::make_shared<Impl::Group>();
      g->seen = now;
      g->parsed = p;
      if (s.groups.size() >= 128)
        g->verdict = 0;
      else
        s.groups[key] = g;
    } else
      g = it->second;
    item.group = g;
    if (g->verdict < 0) {
      unsigned end = p.offset + p.body.size();
      bool bad = p.body.empty() || end > 65535 ||
                 (p.more && p.body.size() % 8) ||
                 (g->end >= 0 && end > unsigned(g->end));
      if (g->flags.count(p.offset) && g->flags[p.offset] != p.more)
        bad = true;
      for (auto &[a, b] : g->parts)
        if (std::max(a, p.offset) < std::min(unsigned(a + b.size()), end) &&
            (a != p.offset || b != p.body))
          bad = true;
      if (!p.more) {
        if (g->end >= 0 && unsigned(g->end) != end)
          bad = true;
        g->end = end;
      }
      if (bad) {
        g->verdict = 0;
        g->parts.clear();
        s.groups.erase(key);
      } else {
        g->parts[p.offset] = p.body;
        g->flags[p.offset] = p.more;
        unsigned cursor = 0;
        for (auto &[a, b] : g->parts) {
          if (a != cursor)
            break;
          cursor += b.size();
        }
        if (g->end >= 0 && cursor == unsigned(g->end)) {
          Parsed joined = g->parsed;
          joined.body.clear();
          for (auto &[a, b] : g->parts)
            joined.body.insert(joined.body.end(), b.begin(), b.end());
          g->verdict = udp(joined) && (s.replay_datagram || has_native_records(joined.body));
          g->parsed = std::move(joined);
          g->completed_input = item.raw.input_frame;
          g->parts.clear();
          s.groups.erase(key);
        }
      }
    }
  } else if (valid) {
    item.accepted = udp(p) && (s.replay_datagram || has_native_records(p.body));
    if (item.accepted)
      item.parsed = std::move(p);
  }
  s.pending_bytes += item.raw.bytes.size();
  s.pending.push_back(std::move(item));
  return drain(now);
}
PacketBatch PacketProcessor::drain(double now, bool force) {
  auto &s = *impl_;
  PacketBatch out;
  for (auto it = s.groups.begin(); it != s.groups.end();)
    if (force || now - it->second->seen >= 2) {
      it->second->verdict = 0;
      it = s.groups.erase(it);
    } else
      ++it;
  while (!s.pending.empty()) {
    auto &p = s.pending.front();
    bool overflow = s.pending_bytes > 8 * 1024 * 1024;
    if (p.group && p.group->verdict < 0) {
      if (!force && !overflow && now - p.group->seen < 2)
        break;
      p.group->verdict = 0;
      p.group->parts.clear();
      p.group->flags.clear();
      s.groups.erase(std::to_string(p.raw.interface_id) + "/" +
                     p.group->parsed.key);
    }
    auto raw_size = p.raw.bytes.size();
    if (p.accepted || (p.group && p.group->verdict == 1)) {
      if (!p.raw.input_frame)
        p.raw.input_frame = p.raw.frame;
      if (!s.replay_datagram) p.raw.frame = ++s.saved;
      if (p.group) {
        if (p.raw.input_frame == p.group->completed_input) {
          ++out.acceptedDatagrams;
          s.candidate(p.raw, std::move(p.group->parsed), now);
          p.group->end = -1;
        }
      } else {
        ++out.acceptedDatagrams;
        s.candidate(p.raw, std::move(p.parsed), now);
      }
      if (!s.replay_datagram) out.accepted.push_back(std::move(p.raw));
    }
    s.pending_bytes -= raw_size;
    s.pending.pop_front();
  }
  double mark = s.watermark + std::max(0.0, now - s.last_now);
  while (!s.waiting.empty()) {
    auto &w = s.waiting.front();
    auto &r = w.record;
    Direction d = Direction::unknown;
    auto it = w.unresolved ? s.votes.find(route(r)) : s.votes.end();
    if (it != s.votes.end()) {
      unsigned count = 0;
      bool conflict = false;
      for (auto &[sig, v] : it->second)
        if (std::abs(v.first - r.epoch) <= 120 &&
            v.second != Direction::unknown) {
          if (count && d != v.second)
            conflict = true;
          d = v.second;
          ++count;
        }
      if (count < 2 || conflict)
        d = Direction::unknown;
    }
    double wait = w.unresolved ? (d == Direction::unknown ? 15 : 2) : 0;
    if (!force && s.waiting.size() <= 8192 &&
        s.waiting_bytes <= 8 * 1024 * 1024 && mark - r.epoch < wait)
      break;
    if (w.unresolved && d != Direction::unknown) {
      r.direction = d;
      r.direction_source = "cross_interface_cipher";
      bool redundant = !w.frames.empty();
      for (auto &f : w.frames) {
        std::set<Direction> ds;
        auto found = s.exact.find(bytes_key(f.bytes));
        if (found != s.exact.end())
          for (auto &e : found->second)
            if (e.adapter != r.interface_id && std::abs(e.when - r.epoch) <= 1)
              ds.insert(e.direction);
        if (ds != std::set<Direction>{d})
          redundant = false;
      }
      r.skip_upload = redundant;
    }
    s.waiting_bytes -= w.payload_bytes;
    if (!r.native_segment.empty())
      out.candidates.push_back(std::move(r));
    s.waiting.pop_front();
  }
  return out;
}
} // namespace omnitreign::capture
