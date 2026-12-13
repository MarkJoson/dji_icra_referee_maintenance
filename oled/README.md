# MC02 OLED 播放器

在主机上用 FFmpeg 把视频转换成 128×64 的单色帧，再用 MIPS 播放器逐帧写入 MC02 的 `/dev/rm_oled`。画面等比例缩放，默认每秒 15 帧。

```sh
bash firmware_apps/oled/build.sh
python3 firmware_apps/oled/encode.py input.mp4 firmware_apps/oled/build/video.bin
```

通过 USB SSH 把 `build/oled-play` 和 `build/video.bin` 传到设备 `/tmp` 下，再从 USB SSH 会话运行：

```sh
cd /tmp
chmod +x oled-play
./oled-play 15 video.bin "$(pidof wifiapp)"
```

使用 `--fps` 转码时，播放命令要填写相同的帧率。播放器在播放期间暂停 `wifiapp`，以独占屏幕。结束或播放器退出时，独立进程会恢复 `wifiapp`。在设备的空闲状态下通过 USB 操作。

本次播放素材为「あにら」制作的影绘 PV。[原发布](https://www.nicovideo.jp/watch/sm8628149) · [存档](https://archive.org/details/nicovideo-sm8628149)
