<p align="center"><img src="docs/images/omnitreign-title.png" width="564" alt="Omnitreign"></p>

# Omnitreign

Omnitreign 是 Smillick 为《艾尔登法环 黑夜君临》玩家制作的 Windows 对局录制与复盘工具.

[下载 0.97.3 Windows x64](https://github.com/Smiunion/Omnitreign/releases/download/v0.97.3/Omnitreign-0.97.3-Windows-x64.zip) · [本体使用教程](https://omnitreign.smillick.org/guide) · [遗物抽取图文教程](https://omnitreign.smillick.org/relics) · [更新日志](CHANGELOG.md) · [网卡诊断](#网卡诊断)

## 更新到 0.97.3

在客户端首页点击"检查更新". 0.97.2 文件完整时只需下载约 8.36 MiB 的增量包. 其他版本或文件不完整时会下载完整包.

首次安装或手动更新请下载 [Windows x64 完整包](https://github.com/Smiunion/Omnitreign/releases/download/v0.97.3/Omnitreign-0.97.3-Windows-x64.zip), 退出旧版和后台采集, 将全部文件解压到新文件夹, 再打开 `Omnitreign.exe`. 如果录制保存在旧目录, 请保留旧目录并在设置中选回原路径.

## 遗物抽取

在"系统设置 > 功能"确认 Relics 可用, 在第一局出击前开启遗物种子解析, 选择全程实时解码并开始采集. 回圆桌后先别退出游戏, 到"遗物抽取 > 预设置"导入本进程种子, 再校准位置, 选择目标和规划路线. 公开版不读取游戏存档.

半自动和自动选品需要按 **Win+G** 打开并固定 **Omnitreign Relics** 悬浮窗. 请完整露出左侧商店界面. 换店超时后请手动进入目标商店的商品第一栏, 再按 F3 继续. 目前使用自动选品需要将游戏语言切换为简体中文. 购买数量和付款由你确认. [从设置到确认购买的图文教程](https://omnitreign.smillick.org/relics)

商店全解锁时, 每次切换分类的默认耗数为小壶 69, 收藏家 141. 未全解锁请[按固定遗物的词条数设置](https://omnitreign.smillick.org/relics#refresh).

当前步骤卡住时, 核对商人和栏位, 点[手动执行脚本](https://omnitreign.smillick.org/relics#manual), 收起 Win+G 后回游戏按 F3. 手动翻页只发剩余次数, 漏翻请按 Pause 停止并重新校准. 已经自己做完的步骤直接勾选当前行, 程序会跳过这一步.

按 F3 前请收起 Win+G, 回到游戏单独按下并松开 F3.

**如需排查, 按 Win+R 打开 `%LOCALAPPDATA%\Omnitreign\relic-tabs`. F3 无反应时看 `f3.log`, 翻页异常时看最新的 `.tsv` 文件.**

## 当前功能

- **实时地图** 显示目标夜王, 地图模板, 罪域, 红化据点, 随机事件和缩圈倒计时. 大空洞支持切换表层与下层, 查看水晶交互点, 主城头目, 神授塔增益和楼顶异变.
- **队伍状态** 开启“全程实时解码”后, 缩略地图用红圈标出当前被锁定的队员, 并在头像下方显示锁定者. 可在“系统设置 > 功能”开启石剑钥匙显示. 数量按遗物, 拾取和开锁记录估算, 商店购买暂未计入.
- **连续录制** 在“系统设置 > 采集与本地数据”选择“连续录制, 自动分局”. 每局结束后自动分开保存. 同局掉线重连后可继续原有进度.
- **战绩复盘** 回看三人的路线, 装备, 遗物, 奖励球选择, 倒地救援和夜王战经过. 可查看商人武器的深夜词条, 红武图标, 遗物和金色武器庇佑的数值说明.
- **遗物出率** 在战绩复盘中选择目标遗物, 点击"测算出率", 估算在商店抽到它的机会.

## 第一次使用

1. 在 [Releases](https://github.com/Smiunion/Omnitreign/releases/latest) 的 Assets 中选择以 `-Windows-x64.zip` 结尾的完整包. 将整个 ZIP 解压到一个文件夹, 双击 `Omnitreign.exe`.
2. 阅读首页公告并勾选同意. 已有复盘 JSON 可以从“战绩复盘”直接打开.
3. 录制前, 在“系统设置 > 采集与本地数据”检查 Npcap. 使用加速器或 VPN 时, 先建立连接, 再进入“实时抓包”点击“开始采集”. 客户端会按当前路由选择网卡.

### 游戏内悬浮窗

开始采集后, 客户端通过 Xbox Game Bar 打开 **Omnitreign Map** 查看地图, 通过 **Omnireign Power** 查看掉球和奖励选择. 首次打开会为当前 Windows 用户注册小组件. 如果取消授权, 录制仍会继续, 可以在“实时抓包”页点击“打开悬浮窗”重试.

按 `Win+G` 将缩略地图和展开地图分别拖到合适的位置并点图钉固定. 默认按 `F8` 切换不透明度, `F9` 切换地图大小, `F10` 切换大空洞地图层级. 快捷键可在“系统设置 > 快捷键”修改.

### 安装 Npcap

尚未安装驱动时, 在 Windows **命令提示符 (cmd.exe)** 粘贴下面一行. 下载完成后会打开官方安装向导, 按提示确认管理员授权并完成安装. 也可以从 [Npcap 官方下载页](https://npcap.com/#download) 手动下载安装.

```cmd
curl.exe -fL "https://npcap.com/dist/npcap-1.90.exe" -o "%TEMP%\npcap-1.90.exe" && start "" /wait "%TEMP%\npcap-1.90.exe"
```

## 抓包源码

桌面客户端的 C++ 采集入口是 [record()](source/native/capture/recorder.cpp#L471). 它在开始采集时打开网卡, 把读到的报文交给筛选和录制逻辑. 玩家 ZIP 内的 `source/native/capture/` 附有相同的源码.

## 反馈

发现复盘遗漏或词条数值有误, 可以在复盘列表选中那一局, 点击"上传对局". 确认后只提交这局的明文报文和当时的复盘 JSON. 反馈时附上提交编号, 方便作者对照. 也欢迎在 Smillick 的黑环小群 1106736320 交流. [Smillick 的 Bilibili 主页](https://space.bilibili.com/361655499)

本项目与游戏开发商、发行商无隶属或合作关系. 游戏名称、商标、图标和贴图等素材归 FromSoftware 及相关权利方所有. 请尊重同局玩家, 不要用复盘中的路线或掉落信息挂人、引战.

## 网卡诊断

如果采集一直收不到对局信息, 或切换加速器后地图不再更新, 可以按以下顺序排查.

1. **查看当前网络出口.** 在解压目录双击 `查看网卡状态.cmd`. 对照“当前 Up 网卡”“默认和 /1 路由”与“已保存的选中网卡”. 最后一项来自最近一次采集记录. 按回车刷新, 输入 `Q` 退出.
2. **检查 Npcap 能否打开网卡.** 双击 `client\tools\Omnitreign-Check-Adapters.cmd`. `[OK]` 表示可以打开, `[FAIL]` 表示该网卡打开失败. 如果出现 `[ERROR]`, 先看提示, 再到“系统设置 > 采集与本地数据”检查 Npcap.
3. **核对游戏实际使用的网卡.** 部分虚拟网卡打开失败时仍可开始采集, 但经过这些网卡的对局信息可能遗漏. 如果切换了 Wi-Fi, 有线网络或加速器, 请在本局结束后停止采集, 等网络连接稳定再重新开始.

两个工具都不会更改网卡设置. 如需启用或停用网卡, 请在 Windows 网络设置中手动操作.
