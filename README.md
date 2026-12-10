<p align="center"><img src="docs/images/omnitreign-title.png" width="564" alt="Omnitreign"></p>

# Omnitreign

Omnitreign 是 Smillick 为《艾尔登法环 黑夜君临》玩家制作的 Windows 对局录制与复盘工具. 

[下载 Windows 客户端](https://github.com/Smiunion/Omnitreign/releases) · [更新日志](CHANGELOG.md)

## 当前功能

- **实时地图**显示目标夜王、地图模板、罪域、红化据点和随机事件. 地图会随攻略进度和奖励球掉落更新, 收到对局时钟后还会显示缩圈倒计时.
- **战绩复盘**可以对照三人的行动路线、装备、遗物和奖励球选择, 查看倒地救援与夜王战经过. 在地图信息下还可以查看本局商人出售的装备、价格与词条. 遗物和金色武器庇佑附有作者整理的数值说明.
- **游戏内悬浮窗**随桌面版一起提供. 开始采集后, 客户端通过 Xbox Game Bar 打开 **Omnitreign Map** 看地图和 **Omnireign Power** 看掉球与奖励选择. 首次使用会为当前 Windows 用户注册小组件. 按 `Win+G`, 点窗口上的图钉即可在返回游戏后继续显示.

## 第一次使用

1. 在 Releases 的 Assets 中选择名称以 `-Windows-x64.zip` 结尾的客户端包. 把整个 ZIP 解压到一个文件夹, 双击 `Omnitreign.exe`.
2. 阅读首页公告并勾选同意. 如果手里已有复盘 JSON, 可以直接从"战绩复盘"打开.
3. 要录制自己的对局, 先在"系统设置"的"功能"页查看 Npcap 状态. 显示已安装后, 进入"实时抓包", 选择网卡并点击"开始采集". 开始和停止采集的按键可以在"系统设置"的"快捷键"页修改.

首次打开悬浮窗时, 如果 Windows 请求授权, 确认后即可使用. 取消授权仍会继续录制, 可以在"实时抓包"页点"打开悬浮窗"重试. 如果系统移除了 Xbox Game Bar, 先从 Microsoft Store 恢复它.

### 安装 Npcap

尚未安装驱动时, 在 Windows **命令提示符 (cmd.exe)** 粘贴下面一行. 下载完成后会打开官方安装向导, 按提示确认管理员授权并完成安装. 也可以从 [Npcap 官方下载页](https://npcap.com/#download) 手动下载安装.

```cmd
curl.exe -fL "https://npcap.com/dist/npcap-1.90.exe" -o "%TEMP%\npcap-1.90.exe" && start "" /wait "%TEMP%\npcap-1.90.exe"
```

## 抓包源码

桌面客户端的 C++ 采集入口是 `record(const RecordOptions &opt)`. 它在开始采集时打开网卡, 把读到的报文交给筛选和录制逻辑. 玩家 ZIP 内的 `source/native/capture/` 附有相同的源码. [查看 record()](source/native/capture/recorder.cpp#L380)

## 更新与反馈

客户端进入首页会自动检查更新. 有新版时点击"检查更新"查看公告, 再点"确认更新". 更新会保留录制路径、快捷键和已有复盘.

发现复盘遗漏或词条数值有误, 可以在复盘列表选中那一局, 点击"上传对局". 确认后只提交这局的明文报文和当时的复盘 JSON. 反馈时附上提交编号, 方便作者对照. 也欢迎在Smillick的黑环小群 1106736320 交流. [Smillick 的 Bilibili 主页](https://space.bilibili.com/361655499)

本项目与游戏开发商、发行商无隶属或合作关系. 游戏名称、商标、图标和贴图等素材归 FromSoftware 及相关权利方所有. 请尊重同局玩家, 不要用复盘中的路线或掉落信息挂人、引战.
