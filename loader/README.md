# loader

`loader.c` 是最终交付 `libjpeg.so` 的 C 壳：内嵌 xz 压缩的内层 Go
`.so`（garble -tiny 构建），首次调用时解压到 sealed memfd、
同进程 `dlopen(/proc/self/fd/<n>)`、转发 `jpeg_start/jpeg_stop/
jpeg_status`，随后 `madvise(DONTNEED)`
丢弃载荷页。不起子进程、不落盘载荷文件。

运行时依赖：`liblzma.so.5`（dlopen，无 DT_NEEDED；Python `lzma`
模块能用的环境都有）。缺失时 `jpeg_start()` 返回 -1、
`jpeg_status()` 报 `codec_error` code 1。`jpeg_status()` 返回的
指针归 loader 所有，同线程下一次调用前有效，调用方需立即拷贝。
库刷新关闭时（`IMGKIT_UPDATE=0` / `PREVIEW_UPDATE=0`，启动器
在 `SITE_ASSET_REFRESH="0"` 或旧名等价设置时会设置前者）不做
自替换，磁盘上保留真文件，下次启动才能起来。候选库时间戳
不合理（如可复现构建镜像的 epoch 戳）时不照抄：用目标文件
原戳，再不行用当前时间。

构建见 `../build.sh`（garble 内层 → `xz -9e` → gcc 打包）。
`payload.bin`（xz 后 xor 混淆）由构建生成，不入库。
