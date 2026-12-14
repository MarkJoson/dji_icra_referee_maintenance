# MC02 维护升级包

这是独立于 dumper 的 USB 升级安装包，包含 SSH、Wi-Fi、USB NCM 配置和备用的重建版 `wifiapp_v2`。原厂 `wifiapp`、`appmd5`、`param.dat`、错误码表和无线驱动继续由原厂程序使用。

## 生命周期

| 动作 | USB 升级后 | 以后每次开机 |
| --- | --- | --- |
| 安装/更新公钥、工具、默认 Wi-Fi 配置 | 执行一次 | 不执行 |
| 将 root 密码设为 `123` | 执行一次 | 不重复修改 |
| 配置和启动 SSH | 生成缺失的 Ed25519/ECDSA 主机密钥，复用现有服务或启动 SSH | 保留主机密钥；若上次升级中断导致缺失，开机幂等补齐并重载 SSH |
| USB TCP 60012 维护终端 | 已有 USB 网口时启动一次；退出后不拉起 | 不启动 |
| 尝试连接默认 Wi-Fi | 本次启动周期检查一次 | 检查一次 |
| RMTool 串口 + USB NCM 网卡 | 安装驱动并写入持久启动配置，当前 USB 连接继续使用原配置 | 每次开机启用 ACM 和 NCM |
| 重建版 `wifiapp_v2` | 安装到 `/etc/rm-maint/bin/wifiapp_v2` 并启动切换监听 | 原厂 `wifiapp` 由原有入口启动，监听器等待按键 |

快速短按并松开返回键五次，可在原厂 `wifiapp` 和重建版 `wifiapp_v2` 之间切换。每次按住最多 500 毫秒，相邻两次松开间隔最多 600 毫秒，从第一次按下到第五次松开最多 2.5 秒。切换后有 1.5 秒冷却时间。切换只对本次开机有效，重启后由原厂入口启动 `wifiapp`。`rm_deamon` 继续运行并负责原厂程序和 RMTool 升级。使用重建版时，监听器会在它退出后重新启动它，输出写入 `/tmp/rm-maint/wifiapp_v2.log`。

**开机默认尝试 `RMDump`，但主程序优先。** 已关联、已有地址，或存在无线/DHCP/AP 管理进程时跳过，包括厂商的虚构占位 SSID；未知状态也跳过。脚本不会结束已有进程、卸载驱动、覆盖 `/tmp/RM-wpa.conf` 或抢回网络。因此主程序已管理无线时，本包不会保证最终连接到 `RMDump`。

真机 `rm-mc02` 已确认使用设备现有的开机 Wi-Fi 配置可以自动连上 `RMDump`。

Wi-Fi 检查等待同一个 `wifiapp` 进程连续存在 5 秒，再等待 30 秒初始化。等待应用最多 120 秒，超时只跳过连网，不影响 SSH/TCP 服务。进程存在不能证明屏幕已刷新，仍需真机验收。无管理进程时，启动独立 supplicant 和 DHCP；AP 不可达不会阻塞安装。后续重连由 supplicant 完成；厂商停止它后，本包不重新拉起。

安装后的后台程序 `runtime.sh` 配置 SSH 主机密钥、检查维护服务，并运行 `boot-wifi.sh`。以后每次开机，维护包通过 `rm_delay_init.sh` 运行 `boot-wifi.sh`，由它完成该启动周期的 Wi-Fi 检查。安装器会替换精确匹配的旧 `rmd-autowifi` 代码块，SSH 继续由原厂 `sshd_init.sh` 启动。

## 构建

在 `firmware_apps/maintenance/` 下执行：

```sh
bash ./build_maintenance.sh
# 或显式指定公钥及 SSID：
bash ./build_maintenance.sh --pubkey /path/to/id_rsa.pub --ssid RMDump
```

默认公钥取 `ssh -G rm-mc02` 中已有 IdentityFile 对应的 `.pub`；缺失会报错，不生成客户端密钥、不读取私钥。公钥按类型和密钥内容去重追加，保留已有授权和选项。

安装时将 root 密码设为 `123`，使用设备已有的 MD5-crypt 格式；更新 root 密码及 shadow 的改密日期，保留其他账户和公钥。无 RTC 时改密日期至少为 1，避免原厂日期 0 被解释为“下次登录必须改密”。密码文件一起备份、一起回滚。不修改 SSH 的密码认证策略，能否通过 SSH 使用密码仍取决于原厂配置。

Wi-Fi 参数使用 `RMD_SSID`、`RMD_PSK`，空值时默认分别为 `RMDump`、`12345678`；`--ssid` 优先于环境变量。支持 8–63 字节口令或 64 位十六进制 PSK。SSID 以十六进制写入配置，口令在构建端派生为 WPA PSK，不做 shell 插值。需要自定义口令时通过环境传入；构建日志不打印它。

构建使用仓库内 OpenWrt MIPS 大端/uClibc 工具链。socat 固定为 1.8.0.3，从 Debian 上游源码镜像下载，校验 SHA-256：

```text
01eb017361d95bb3a6941e840b59e4463a3fabf92df4154ed02b16a2ed6a0095
```

关闭 OpenSSL、readline 和 libwrap，工具静态链接；默认 `SOURCE_DATE_EPOCH=0`。源码归档缓存于 `build/vendor/`，后续构建可以离线执行。`COPYING` 与各自的源码一起保留在本地。

维护包构建会调用 `rebuild_mc02/bin/build-app --mips`，把去除调试符号的 `wifiapp_v2` 加入载荷，并在 `manifest.json` 中记录它的 SHA-256。重建版使用独立入口，由返回键切换监听器启动。

产物：

```text
build/FQ1702_MC02_v07.00.00.19_Maintenance.encx
build/manifest.json
```

包内三个文件为安装脚本、静态启动器、工具/配置 tar.gz，沿用 MC02 的 32 字节表和外层加密格式。构建会复解并逐字节检查内容。包包含 Wi-Fi 派生密钥，产物权限为 `600`，不要将其当作不含凭据的通用固件发布。

安装脚本携带写入 SSH 授权的公钥、root 密码哈希和准备持久 USB 启动配置的逻辑。`payload.tar.gz` 里的文件用于设备运行及手动维护。

维护包的 `.encx` 应用版本为 `7.0.0.19`，构建会核对包头版本并将其写入 `manifest.json`。

## 安装与连接

本项目的构建和测试不会自动刷机。确认设备型号后，在 RMTool 中通过 USB 选择 Maintenance 包。安装器在设备文件系统中检查空间、校验载荷、暂存文件、备份旧文件，再提交更改。

启动器关闭所有继承的非标准文件描述符，重定向标准输入输出、解除信号屏蔽并脱离会话。后台任务等待安装进程及其 start time 对应的进程消失后才执行，不继承 loader 的串口、USB、UDP 或 IPC socket。安装器不等待 Wi-Fi，不调用 `reboot`。

SSH 在设备本地补齐 Ed25519/ECDSA 主机密钥，保留原 RSA 密钥和认证设置。配置校验通过后，会尝试重载已识别的 SSH 主进程，其余服务会在下一次启动时读取新配置。主机密钥在每台设备上生成。

```sh
ssh root@192.168.77.1 'uname -a'
printf 'uname -a\nexit\n' | nc 192.168.77.1 60012
```

TCP 60012 提供 USB 直连的明文 root 命令 shell，仅绑定 `usb0` 上的 `192.168.77.1`，只接受对端 `192.168.77.2`，最多同时执行 4 个会话。设备在安装时尚无这个 USB 网口则记录 `usb_unavailable`。Wi-Fi 上的远程维护使用带认证的 SSH。端口被其他进程占用时记录 `port_in_use`，保留当前占用者。

## 持久 USB NCM 网卡

安装完成后，从下一次开机起，设备在 USB 外设模式下同时启用 RMTool ACM 串口和 CDC-NCM 网卡。设备地址为 `192.168.77.1/30`，主机通过 DHCP 获得 `192.168.77.2`，可用已有公钥通过 USB 登录 SSH。DHCP 只绑定 `usb0`，不下发网关或 DNS。每台设备生成一对 MAC 地址，后续重启和重装维护包时沿用。

如果 NCM gadget 初始化失败，本次开机会执行原有 ACM 初始化。已知双 ACM 配置下，第二串口维护终端会在回退且 `/dev/ttyGS1` 存在时启用。

适用范围为 MC02 原厂 Linux 3.10.49 的单 ACM 和已知双 ACM 启动配置。安装器会把可验证的旧版单次启动预约迁移成持久配置。设备上已有的持久 NCM 配置继续生效，未知的内核或 USB 启动配置会跳过。安装时的处理结果在 `/tmp/rm-maint/usb-ncm.status`，开机日志在 `/tmp/rm-maint/usb-gadget.log` 和 `/tmp/rm-maint/usb-network.log`。

安装包携带从 [usb-ncm](usb-ncm/) 源码重编的模块，含原厂 `sk_buff` ABI 调整与 Windows NTB32 签名修复。

## 双串口维护终端

`usb-gadget.sh` 可在开机时替换原厂加载 `g_serial` 的位置，须保留前面的 `ci_hdrc`、`libcomposite` 和 `usb_f_acm` 模块加载，并在脚本失败时继续执行原来的 `g_serial` 加载。它使用已在真机验证的 `FFF0:0008` 和 `EF/02/01`，将两组 ACM 按 RMTool、维护的顺序加入同一 USB 配置。Windows 下接口 ID `MI_00` 对应 RMTool，`MI_02` 对应维护终端。

已经有 `/dev/ttyGS1` 时，可以在升级完成后通过设备上的 root 会话运行：

```sh
sh /etc/rm-maint/usb-console.sh
```

脚本用 `/tmp` 中的临时副本覆盖当前启动周期的 `/etc/inittab` 视图，并通知 BusyBox init 重新读取。打开第二个 COM 口并按回车即可进入免登录 root shell。重启后挂载消失，init 重新读取设备原有的 `inittab`。已经有终端配置时脚本会保留它。只有 `ttyGS0` 的设备需先通过开机配置启用双 ACM，运行中卸载 `g_serial` 曾在真机上卡在内核中。

## 状态、备份与回退

设备运行文件位于 `/etc/rm-maint/`。公钥位于 `/root/.ssh/authorized_keys`，默认 Wi-Fi 配置位于 `/etc/rm-maint/wpa.conf`。

```sh
cat /tmp/rm-maint/*.status
cat /tmp/rm-maint/backup.path
cat /tmp/rm-maint/install.log
cat /tmp/rm-maint/launcher.log
```

SSH、TCP、Wi-Fi 分别记录状态及日志。`ssh_host_keys.status` 记录主机密钥是否已配置，以及是否已请求重载 SSH。`connection_requested` 表示已请求连 Wi-Fi，设备关联和 DHCP 可通过网络状态确认。应用等待超时为 `app_timeout`；已有管理进程为 `skipped_manager_present`。

安装器取得安装锁并校验本次载荷后，会在检查空间和解包前清理异常中断遗留的 `/etc/.rm-maint-stage.<PID>` 暂存目录。提交时先把旧维护目录移入备份，再替换为本次的完整载荷。升级中的可捕获错误会恢复维护目录、SSH 授权目录、root 密码文件和启动脚本。每次部署在 `/etc/rm-maint-backups/` 下创建一个独立的回退目录，路径记在 `backup.path` 中。空间不足时提前失败。

人工回退时先记录 `backup.path`，检查其中的 `rm_delay_init.sh`、`ssh/` 和 `maintenance/`：

1. 用备份的启动脚本原子替换当前 `rm_delay_init.sh`，撤销本次 Wi-Fi 开机入口。首次部署的备份可能包含此前的旧 `rmd-autowifi` 入口，应按实际需要保留或移除那一段。如果本次增加了 SSH 主机密钥配置，备份目录里也会有原 `sshd_config`，恢复前用 `sshd -t -f` 校验。
2. 若备份含 `rm_init.sh` 或 `inittab`，分别将它们原子替换回 `/etc/robomaster/bin/rm_init.sh` 和 `/etc/inittab`。USB 配置在下次启动时生效。若安装流程运行过多次，恢复 USB 配置时使用首次写入持久配置的那份备份。
3. 恢复备份的 `ssh/`、`maintenance/`；相应目录不存在表示部署前没有该目录。按 `password-path` 将 `password-file` 恢复到原密码文件。若需保留以后另加的公钥或账户变化，应先合并，勿直接覆盖。
4. 若需要结束本次服务，只根据 `/tmp/rm-maint/*.pid` 中的 **PID 和进程 start time** 核对并结束本包启动的进程，不能使用 `killall`。复用的 SSH 不属于本包，不能结束。当前 SSH 会话依赖的服务应最后处理。

这些步骤不会自动执行，也不需要重启主程序。跨目录安装不是断电事务：突然掉电或 `SIGKILL` 无法触发 shell 回滚，需用保留的备份恢复。恢复不完整时状态为 `failed_rollback_incomplete`，不要仅凭 RMTool 的成功提示判断安装结果。

## 验证

```sh
python3 ./test_maintenance.py
python3 ./test_maintenance_network.py
```

第一组使用临时根目录和模拟工具，验证安装、失败回滚、密钥保留、封装、Wi-Fi 避让和 native/MIPS 启动器的句柄释放。USB 测试覆盖两次模拟开机、重装后的 MAC、旧预约迁移和 gadget 失败时的 ACM 回退。

第二组使用 bwrap 的独立文件系统、PID 和网络命名空间，运行真实 OpenSSH 与 QEMU 下的目标 MIPS socat；验证免密远程命令、四会话限制、重复安装、端口占用及开机仅执行 Wi-Fi。仅使用临时测试密钥，不监听宿主网络，也不访问设备。非特权 namespace 中 SSH 使用映射用户及 22222 端口，无应用的 120 秒等待缩短至 3 秒；这些仅是测试夹具替换，不改变生产配置。

真机验收尚需分别覆盖在线、离线 USB 升级，检查 `wifiapp` 恢复、屏幕刷新、正常通信；随后连续冷启动两次，检查 RMTool 串口、NCM DHCP 和 USB SSH，并确认默认 Wi-Fi 检查执行、TCP 60012 维护终端未随开机启动。
