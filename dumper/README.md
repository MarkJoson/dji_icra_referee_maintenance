# MC02 RMDump

在本目录编译静态 MIPS 程序并打包：

```sh
bash ./build_dumper.sh
python3 -I ./make_dump_pkg.py
```

默认生成 `build/FQ1702_MC02_v07.00.00.18_RMDump.encx`。打包器用本目录的 `update.sh` 和对应原版模块的 `module_state_errno.csv`，支持用 `--dumper`、`--script`、`--csv`、`--template`、`--out` 指定输入和输出。

`receive_rootfs.py` 和 `rmd_shell.py` 是设备端 dumper 的配套客户端。根文件系统快照通过接收器的 `--out` 指定保存位置。

```sh
bash ./test_dump_pkg.sh
```

测试需要 `qemu-mips` 和 `bwrap`，在独立网络和进程命名空间验证封装、模拟升级与导出。
