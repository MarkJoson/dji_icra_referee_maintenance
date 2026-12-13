#!/usr/bin/env python3
import argparse
import subprocess


WIDTH = 128
HEIGHT = 64
PAGES = HEIGHT // 8


def pack_frame(pixels):
    frame = bytearray(WIDTH * PAGES)
    for y in range(HEIGHT):
        page, bit = divmod(y, 8)
        row = pixels[y * WIDTH:(y + 1) * WIDTH]
        for x, pixel in enumerate(row):
            if pixel >= 128:
                frame[x * PAGES + page] |= 1 << bit
    return frame


def main():
    parser = argparse.ArgumentParser(description="Convert a video to MC02 OLED frames.")
    parser.add_argument("input")
    parser.add_argument("output")
    parser.add_argument("--fps", type=int, choices=range(1, 61), default=15,
                        metavar="1..60")
    args = parser.parse_args()
    filters = (
        f"fps={args.fps},scale={WIDTH}:{HEIGHT}:force_original_aspect_ratio=decrease,"
        f"pad={WIDTH}:{HEIGHT}:(ow-iw)/2:(oh-ih)/2,format=gray"
    )
    command = ["ffmpeg", "-v", "error", "-nostdin", "-i", args.input, "-map", "0:v:0",
               "-vf", filters, "-an", "-f", "rawvideo", "-c:v", "rawvideo",
               "-threads:v", "1", "-pix_fmt", "gray", "pipe:1"]
    count = 0
    with open(args.output, "xb") as output, subprocess.Popen(command, stdout=subprocess.PIPE) as ffmpeg:
        while pixels := ffmpeg.stdout.read(WIDTH * HEIGHT):
            if len(pixels) != WIDTH * HEIGHT:
                raise SystemExit("ffmpeg returned a partial frame")
            output.write(pack_frame(pixels))
            count += 1
        if ffmpeg.wait() or not count:
            raise SystemExit("ffmpeg did not produce a playable video")
    print(f"{count} frames at {args.fps} fps")


if __name__ == "__main__":
    main()
