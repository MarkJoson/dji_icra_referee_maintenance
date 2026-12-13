# MC02 固件应用包

- [dumper](dumper/) 包含根文件系统导出程序、接收客户端和 RMDump 打包入口。
- [maintenance](maintenance/) 包含一次性维护套件、USB NCM 模块和 Maintenance 打包入口。
- [tools](tools/) 提供两包共用的 `.encx` 打包、解包工具及 SDK 定位脚本。

从工作区根目录构建：

```sh
bash firmware_apps/dumper/build_dumper.sh
python3 -I firmware_apps/dumper/make_dump_pkg.py
bash firmware_apps/maintenance/build_maintenance.sh
```

编译和打包产物分别写入 `dumper/build/` 和 `maintenance/build/`。两包各自构建，默认共享原位置的 OpenWrt SDK 和 MC02 原版固件模板。也可以用环境变量 `MC02_SDK` 指定解压后的 SDK，用打包参数 `--template` 指定原版 `.encx`。Python 打包工具需要 `cryptography`。
