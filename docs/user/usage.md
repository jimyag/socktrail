# 使用指南

从 [中文首页](../../README.zh-CN.md) 进入。这里集中说明构建、界面、录制和运行要求。

## 构建与启动

需要 Linux、Go 1.27。仓库已包含生成的 eBPF 对象；普通构建不需要 clang。`CGO_ENABLED=0` 构建出静态二进制，可以直接拷到其他发行版运行；默认的 cgo 构建依赖构建机的 glibc 版本，例如在 Ubuntu 24.04 上构建的要求 glibc 2.34，在 Debian 11、Ubuntu 20.04 上无法启动。

```sh
CGO_ENABLED=0 go build -o socktrail .
sudo ./socktrail
sudo ./socktrail --interface lo
sudo ./socktrail --interface lo --interface br0
sudo ./socktrail --interface br0,dae0
sudo ./socktrail --netns pid:12345 --interface eth0
sudo ./socktrail --netns container:0123456789ab --interface lo
sudo ./socktrail --netns team-a --netns team-b --interface lo
sudo ./socktrail --netns pid:12345 --interface eth0 --drops
sudo ./socktrail --openssl-probe=false  # 禁用默认开启的系统 OpenSSL 探针
sudo ./socktrail --socket-sniff=false   # 禁用默认开启的 socket 层前缀读取
sudo ./socktrail --drops                 # 按需采集内核丢包原因
sudo ./socktrail --interface lo --allow-multiple  # 与已有实例并发运行
```

`./socktrail --version` 无需抓包权限，会输出构建时的 tag、构建时间和 Go 版本；本地未注入 tag 的构建会回退到 Go 构建信息。

默认同一台机器上只允许运行一个 socktrail：第二个进程在任何抓包资源创建之前退出，并提示 `another socktrail is already running; use --allow-multiple to run more than one`。互斥用 `/tmp/socktrail.lock` 上的 `flock`，进程退出（包括崩溃或被 `SIGKILL`）时由内核自动释放，不需要清理残留锁。确实要并发运行（例如分别抓不同网卡或命名空间）时加 `--allow-multiple`，该次运行完全跳过锁；此时两份采集各自加载全套 eBPF 程序，CPU 开销约翻倍。

锁文件按读取权限创建，其他用户也能取得锁；如果路径上已有别人拥有的、当前用户读不到的锁文件（例如 root 建的 0600 文件），启动会在 stderr 提示这一点并继续运行而不上锁，不会误报“已经在运行”，root 也仍可通过只读描述符取得锁。

锁路径上的符号链接、FIFO 和目录也会被拒绝，并提示后继续运行而不上锁。使用内存限制启动 systemd scope 时，父进程在启动子进程前释放锁，实际抓包的子进程重新取得锁并持有至退出；交接期间若有其他实例抢先取得锁，子进程会拒绝启动。

### CPU 与内存分析

用 `--pprof 127.0.0.1:6060` 开启 Go 标准 pprof HTTP 接口，默认关闭，仅接受回环 IP 和端口，也支持 `[::1]:6060`。它在实际抓包进程中启动，适用于 systemd 内存受限模式；监听失败会报错退出，进程结束时关闭接口。该参数也可写入配置文件。

```sh
sudo ./socktrail --interface lo --pprof 127.0.0.1:6060
```

在另一个终端采集并分析；需要安装 Go，分析时使用与运行进程相同的二进制：

```sh
curl -fsS -o cpu.pprof 'http://127.0.0.1:6060/debug/pprof/profile?seconds=30'
curl -fsS -o heap.pprof 'http://127.0.0.1:6060/debug/pprof/heap?gc=1'
curl -fsS -o allocs.pprof http://127.0.0.1:6060/debug/pprof/allocs
go tool pprof -top ./socktrail cpu.pprof
go tool pprof -top -sample_index=inuse_space ./socktrail heap.pprof
go tool pprof -top -sample_index=alloc_space ./socktrail allocs.pprof
```

CPU profile 显示采样期间消耗 CPU 的 Go 调用栈；heap 的 `inuse_space` 显示当前存活的 Go 堆内存及其分配位置，allocs 的 `alloc_space` 显示进程启动以来的累计分配，适合查找频繁分配导致的 GC 压力。把 `-top` 换为 `-http=127.0.0.1:8080` 可打开交互页面查看调用图和火焰图。`/debug/pprof/` 列出其他接口，包括 goroutine 和 trace。CPU 采样只在请求期间开启；堆分配使用 Go 默认采样率。

pprof 不包含 AF_PACKET 的 mmap 抓包环、eBPF map 和其他内核内存，也不能直接解释全部 RSS 或 systemd cgroup 内存；这些需要结合进程和内核统计。接口没有身份认证，本机其他用户也可访问，profile、命令行和调用栈可能包含运行信息。远程分析使用 SSH 隧道，例如在本机执行 `ssh -N -L 6060:127.0.0.1:6060 zj`，再访问本机的 `127.0.0.1:6060`。

### eBPF 内核执行与内存统计

在 pprof 地址上额外开启 `--ebpf-stats`，可查看实际采集进程持有的 eBPF program 和 map，包括已启用的 socket、OpenSSL 和丢包探针。不需要安装 bpftool，也不会枚举或报告其他进程的 eBPF 对象。

```sh
sudo ./socktrail --pprof 127.0.0.1:6060 --ebpf-stats
curl -fsS 'http://127.0.0.1:6060/debug/ebpf?seconds=5'
```

接口返回 JSON，`pid` 是实际采集进程。`seconds` 默认为 1，接受 1–30 的整数；请求会等待该采样窗口，断开连接可取消等待。program 按采样期间的 CPU 占比降序排列，字段含义如下：

- `runtime_ns`、`run_count`：内核累计执行时间和次数；`runtime_delta_ns`、`run_count_delta` 是本次窗口的增量。
- `runs_per_second`、`average_run_ns`：本次窗口的调用频率和平均单次耗时。
- `sample_seconds`：该 program 两次读取计数器之间的实际间隔，调用频率和 CPU 占比按此值计算。顶层 `seconds` 是包含 FD 扫描和元数据读取的整体采集耗时，不用于计算各 program 的速率。
- `cpu_percent_one_core`：执行时间除以实际观测时长，以一个逻辑 CPU 核为 100%；多核汇总可以超过 100%。顶层同名字段汇总本实例各 program。
- `sampled`：是否有完整的前后两次采样。窗口中新加载或计数器重置的 program 为 false，其速率字段不可用于判断开销。
- `memory_bytes_estimate`：内核提供的 program/map 内存估计值。map 另有类型、键值大小和最大容量信息；共享对象按 ID 去重，相同名称但不同 ID 的对象分别计数。
- `program_memory_bytes_estimate`、`map_memory_bytes_estimate`：已取得的估计值之和。单项为 null 表示内核未提供；`memory_complete=false` 或非空 `errors` 表示结果不完整，不能把缺失项当作零占用。

统计使用 `BPF_ENABLE_STATS`，需要 Linux 5.8+ 和足够权限，建议用 sudo；开启失败会报错退出。它临时启用系统范围的 BPF 运行时间统计，有额外测量开销，报告仅筛选当前进程。退出或启动失败时关闭统计描述符，不改写 sysctl；其他工具仍持有统计描述符或已通过 sysctl 开启时，统计会继续。

program/map 内存是估计值，不等于全部内核内存或 cgroup 内存，也不包含 AF_PACKET mmap 抓包环。执行时间仅覆盖 BPF program 运行，不代表所有 tracepoint/kprobe 基础设施和事件传输的成本。结合 pprof、此接口和 RSS/cgroup 数据判断总开销。

### 配置文件

常用参数可以写进配置文件，每次启动自动生效。默认读取 `$XDG_CONFIG_HOME/socktrail/config`；没有设置绝对路径的 `XDG_CONFIG_HOME` 时为 `~/.config/socktrail/config`。以 root 运行时不看 `XDG_CONFIG_HOME`：通过 `sudo socktrail` 启动时读取发起 `sudo` 的用户的 `~/.config/socktrail/config`，否则读取 root 的这个文件，与 GeoIP 目录的规则相同。文件不存在时忽略。`--config /path/to/file` 指定其他文件，这时文件必须存在；`--config none` 不读任何配置文件。

每行一个参数，写法与命令行相同，前面的 `--` 可以省略，参数名与值之间用空格或 `=` 分隔，值可以加单引号或双引号；只写参数名的布尔参数表示开启。空行和以 `#` 开头的行被忽略，行尾不支持注释。可重复的参数（`interface`、`netns`、`process`、`pid`、`cgroup`、`container`）写多行即累加。

```text
# ~/.config/socktrail/config
interface eth0
interface lo
drops
socket-sniff=false
geoip-dir /srv/geoip
filter 'dir:outbound !iface:lo'
```

命令行优先：命令行给出的参数不再读取文件中的同名项；可重复参数由命令行整体替换，不与文件中的值合并。`config`、`completion`、`version` 和 `download-geoip-db` 不能写进文件。未知参数、缺少值或值不合法时启动失败，并报出文件名和行号。socktrail 常以 root 运行，文件由它决定读写哪些路径，所以文件必须是普通文件，属于当前用户、root 或发起 `sudo` 的用户，且组和其他用户不可写，否则拒绝读取。

### 手册

`socktrail --man` 输出 roff 格式的 man 手册，内容由程序的参数、过滤键和界面按键生成，与当前版本一致，不需要抓包权限。直接阅读：

```sh
socktrail --man | man -l -
```

`task install` 会同时把手册安装到 `/usr/local/share/man/man1/socktrail.1`，之后可直接 `man socktrail`。

### Shell 补全

`socktrail --completion bash|zsh|fish` 输出补全脚本，不需要抓包权限。脚本按程序自身的参数生成：补全参数名，`--interface` 补全 `/sys/class/net` 下的网卡，`--netns` 补全 `/run/netns` 下的名字以及 `pid:`、`container:`，`--output`、`--memory-limit` 补全可选值，`--filter` 补全过滤键名和固定取值（如 `dir:outbound`），文件和目录参数补全路径；布尔参数可补全 `=true` 或 `=false`。

```sh
source <(socktrail --completion bash)                     # 写进 ~/.bashrc 长期生效
socktrail --completion zsh > "${fpath[1]}/_socktrail"     # 然后重新执行 compinit
socktrail --completion fish > ~/.config/fish/completions/socktrail.fish
```

### 离线 GeoIP / ASN

先用普通用户下载当月的 [DB-IP Lite](https://db-ip.com/db/lite.php) Country 和 ASN MMDB：

```sh
socktrail --download-geoip-db
```

默认目录是 `$XDG_DATA_HOME/socktrail/geoip/`；没有设置绝对路径的 `XDG_DATA_HOME` 时为 `~/.local/share/socktrail/geoip/`。通过 `sudo socktrail` 启动时，默认读取发起 `sudo` 的用户在 `~/.local/share/socktrail/geoip/` 下的文件。自定义 XDG 目录、服务部署或手动复制数据库时，用 `--geoip-dir /path/to/dir` 指向包含 `dbip-country-lite.mmdb` 和 `dbip-asn-lite.mmdb` 的目录；下载命令也接受这个参数。正常启动不联网；缺库时在界面按 `g`，确认后后台下载并加载，抓包继续运行。通过 `sudo` 启动时默认目录的下载会以原用户身份执行，避免留下 root 所有的数据库。已加载的 GeoIP 默认显示，再按 `g` 隐藏或重新显示。连接表在每条可见连接的来源和目标旁分别显示国旗、ASN 和组织简称；正常渲染只查询当前屏幕可见行，按 GEO 列排序时会查询该组全部连接。完整组织名在选中连接详情中。JSON 快照只查询输出的连接。缺失、损坏或没有命中时不影响抓包，在 `!` 状态页查看库状态。仅为公网 IP 展示国家代码、ASN 和组织；地理位置是数据库估计值。数据库按月更新，可再次执行下载命令。DB-IP Lite 采用 CC BY 4.0 许可，数据来源 [DB-IP](https://db-ip.com)。

安装了 [Task](https://taskfile.dev/) 后，也可用 `task` 或 `task build` 构建，注入 Git 版本和构建时间（同发布构建）；以普通用户运行 `task install` 会先构建，再使用 `sudo install` 将程序安装到 `/usr/local/bin/socktrail` 并设置下面的 file capabilities。

在仓库根目录直接运行 `go install .` 可安装到 Go 的二进制目录；需要抓包权限时另按下文设置 file capabilities。

### 不使用 sudo 运行

可以给安装后的可执行文件授予 Linux file capabilities，但仅有网络权限不够：AF_PACKET 抓包需要 `CAP_NET_RAW`，eBPF 探针需要 `CAP_BPF` 和 `CAP_PERFMON`，conntrack NAT 查询需要 `CAP_NET_ADMIN`，提高 eBPF memlock rlimit 需要 `CAP_SYS_RESOURCE`（5.10 内核必需，一些更新的发行版内核同样适用）。例如：

```sh
sudo install -o root -g "$(id -gn)" -m 0750 ./socktrail /usr/local/bin/socktrail
sudo setcap 'cap_bpf,cap_perfmon,cap_net_raw,cap_net_admin,cap_sys_resource+ep' /usr/local/bin/socktrail
getcap /usr/local/bin/socktrail
socktrail --interface lo
```

安装文件应由 root 持有，并限制可执行用户；这些能力允许读取网络流量。替换二进制后需要重新执行 `setcap`。file capabilities 还会受容器 capability bounding set、`nosuid` 挂载和系统安全策略限制。

这组权限可运行核心抓包、socket 探针和 NAT 查询，但不保证能读取其他用户的 `/proc` 信息或挂载 OpenSSL 用户态探针；失败原因可在 `!` 状态页查看。内核模块 BTF 不允许读取时会提示并跳过可选的 kTLS 探针。需要完整进程信息或 OpenSSL 探针时使用 `sudo`。`--version` 不需要这些权限。

进入其他网络命名空间的 `--netns` 还需要 `CAP_SYS_ADMIN`。安装时设置的 file capabilities 不包含它；跨命名空间采集请用 `sudo socktrail --netns ...`。

`--drops` 默认关闭；开启后按 `kfree_skb` 的原因在内核 per-CPU map 中汇总，每秒读取一次。连接详情显示 DROPS 行，`!` 状态页显示原因排行；JSON 快照顶部的 `drops[]` 是所选网络命名空间的总量，flow 的 `drops` 是原因到次数的映射。全局汇总覆盖该网络命名空间的接口，不受 `--interface` 限定；没有可归属连接的丢包仍计入全局。5.10–5.16 内核没有原因枚举，用 `/proc/kallsyms` 中的释放位置函数名代替；如果符号地址被限制则显示十六进制地址。此统计与 AF_PACKET 抓包环的 `capture_dropped` 是两种不同的丢包。

## 连接录制

在 `conns` 底栏选中一条活动连接，按 `c` 可录制该连接后续 15 秒的原始报文；在 PID 页主表选中 PID 后按 `c`，录制该 PID 后续关联的连接。再按 `c` 提前结束，按 `q` 也会关闭文件。默认写到 `$XDG_STATE_HOME/socktrail/captures/`；没有设置绝对路径的 `XDG_STATE_HOME` 时使用 `~/.local/state/socktrail/captures/`。可用 `--capture-dir /path/to/dir` 修改，需要临时文件时可指定 `/tmp` 下的私有目录；文件权限为 `0600`，目录新建时为 `0700`，大小最多 64 MiB。状态页 `!` 和退出提示给出 PCAPNG 的绝对路径，可用 `tcpdump -nnr <文件>` 或 Wireshark 打开。

文件保存**实际捕获到的原始帧**，录制期间抓包环保留完整帧（最长 64 KiB；平时每帧只留前 16 KiB 多一点，按 `c` 时已在环里的少数帧仍是这个长度，文件记下了它们的原始长度，Wireshark 会显示为截断），明文应用数据可能包含在内；只有按 `c` 后才创建。单连接录制选择一个采集接口，可能漏掉走另一接口的反向报文；PID 录制覆盖所有已选接口，同一报文跨接口可在文件内重复出现。PID 和域名注释来自录制时已关联的证据，晚到事件不会回填。录制期间仍需关注状态页的采集丢包。

问题出现时再按 `c` 往往已经错过。用 `--record-before 10s` 启动时，程序一直在内存里保留最近 10 秒的帧（总量最多 32 MiB，超出时先丢最旧的），按 `c` 后文件先写入其中属于所选连接或 PID 的帧，再接着录后续 15 秒：

```sh
sudo ./socktrail --interface eth0 --record-before 10s
```

这些历史帧按平时的长度截断（前 16 KiB 多一点），归属按帧到达时所在的流判断；PID 录制时按按下 `c` 那一刻的进程关联挑选。开启后每个帧都要复制一份，高负载下会多占 CPU 和最多 32 MiB 内存，所以默认关闭；它只用于交互界面，不能和 `--duration` 一起使用。

### 读回录制文件

```sh
socktrail --read ~/.local/state/socktrail/captures/socktrail-XXXX.pcapng
socktrail --read /path/to/capture.pcapng --output json > replay.json
```

在终端中读回会打开静态的连接界面；重定向文本输出时打印连接报告，`--output json` 输出快照并设置 `source: "pcapng"`。读回只接受 socktrail 录制的以太网、微秒时间戳 PCAPNG（最多 64 MiB），无需 `sudo` 或加载探针。录制时写入的进程、方向、应用和域名注释会补充报文解析；仅从注释恢复的域名在证据中标为 `recorded`，不会伪装成重新解析出的 Host 或 SNI。文件没有保存进程的命令行、父进程、socket I/O、实时内核指标或监听端口，它们在离线界面中不可用。界面一次读取文件并展示最终快照，不模拟录制时的每秒变化。

## 按进程、服务过滤

只关心某些进程时，启动时指定，界面、文本快照和 JSON 都只显示它们、它们参与的连接和它们的 socket 字节：

```sh
sudo ./socktrail --process nginx            # 按进程名，可用通配符，如 'python*'
sudo ./socktrail --pid 1234                 # 这个进程和它所有的子孙进程
sudo ./socktrail --cgroup nginx.service     # cgroup 路径里某一级的名字，可用通配符，如 'docker-*'
sudo ./socktrail --cgroup /system.slice     # cgroup 路径前缀：所有系统服务
sudo ./socktrail --container web             # 容器名、Compose 服务名、Pod 名或至少 12 位的容器 ID 前缀
sudo ./socktrail --process curl --pid 1234 --duration 30s --output json
```

- 几个条件可以同时给，满足任意一个就算选中；同一参数可用逗号分隔多个值，也可重复指定。
- 进程名是内核里的任务名，最多 15 字节：超过 15 字节的名字（如 `systemd-resolved`）按前 15 字节比较。任务名可以被进程自己修改，需要可靠地限定时用 `--cgroup` 或 `--pid`。
- `--pid` 按父子关系判断：子孙进程在进程开始收发网络数据时，从内核事件取得它的父进程，再从 `/proc` 补齐中间没有网络活动的祖先。中间某个进程在这之前就已退出时，链条会断开。
- `--cgroup` 带 `/` 时是路径前缀，按目录边界比较（`/system.slice/nginx` 不匹配 `nginx.service`）；不带 `/` 时和路径里任意一级目录名比较。
- `--container` 按本地 Docker/Pod 元数据匹配名称，也支持通配符；ID 前缀至少 12 位。无法读取元数据时仍可用 ID 前缀匹配，但 bridge 容器的 PID 不在当前网络命名空间内，过滤器无法凭报文推断它。
- 过滤只影响显示：抓包和事件照常全量处理，因为报文要先和进程对上才知道属于谁。没有进程的连接（转发流量、还没从 socket 表补上进程的连接）和入站扫描汇总因此不显示。顶部标出 `ONLY process=…`。

### 按连接条件过滤

在界面按 `/`，或启动时传 `--filter 'port:443 dir:outbound proc:curl'`。空格分隔的条件必须同时满足；`!` 取反，例如 `!iface:lo`。不带键的词沿用原来的子串搜索；值包含 `*` 时按通配符匹配。可用的键：`port`（任一端）、`sport`、`dport`、`ip`（地址或 CIDR）、`proto`、`app`、`state`、`dir`、`iface`、`proc`、`pid`、`svc`、`user`（有效用户名或 UID）、`host`、`ja4`（TLS 客户端指纹，常配合通配符，如 `ja4:t13d*`）、`asn`、`cc`、`fail:true|false`。`sport` 和 `dport` 指已识别的发起端与目标端；方向未知时不能匹配。`asn`、`cc` 需要相应的离线 GeoIP 数据库。

按 `/` 后提示符上方弹出过滤菜单，用法类似斜线命令：还没输入时列出全部过滤键、取值格式和说明，固定取值写在说明后面；输入键名的开头时只剩匹配的键；输入 `键:` 之后改为列出这个键在当前连接中出现过的取值和各自的连接数，按连接数从多到少排列，`proto`、`state`、`dir`、`fail` 当前没出现的固定取值排在最后，注明不在当前连接上。`↑`/`↓`（或 `Shift+Tab`）移动高亮，`Tab` 用高亮项替换正在输入的词：键名后自动加 `:` 并切换到取值列表，取值后自动加空格，菜单回到键列表，以便输入下一个条件；`!` 前缀会保留。`Enter` 应用过滤，`Esc` 清空并退出。菜单超过半屏时只显示一部分，底部注明共有多少项，移动高亮时随之滚动。`app`、`iface`、`proc`、`svc`、`user`、`host`、`ja4` 的取值每秒刷新；含空格的取值无法写进过滤词，所以不列出。输入未知键时菜单标题列出全部可用键；过滤词不合法时，按 `Enter` 后才在提示符旁显示原因。`socktrail -h` 在参数说明后列出全部过滤键，`?` 帮助页也有一份；shell 补全（见[Shell 补全](#shell-补全)）可以补全 `--filter` 的键名和固定取值。

界面过滤后，主表只保留有匹配连接的行，底栏只列出这些连接；只含进程 socket I/O、没有连接的行仍可用普通文本搜索。输入有误时底栏显示原因，保留输入供修改。`--filter` 过滤文本、JSON 快照的连接和域名汇总、以及实时 NDJSON；快照的采集总量、进程 socket I/O 和服务总量仍表示整个采集范围。

## 页面与接口选择

默认进入整机 PID 页，显示所选网络命名空间的进程 socket 收发量与跨接口识别的连接、Host/SNI。按 `5` 打开进程分组页：默认按进程所在的 systemd 服务或容器（cgroup 路径里最内层的 `.service` 或 `.scope`）分组，行上的收发量是组内进程的 socket 字节之和；按 `b` 在五种分组间切换：服务、完整的 cgroup 路径、进程树（一个进程和它在同一服务里的子孙进程，如 nginx 的主进程和 worker，或终端里的 shell 和它启动的命令）、可执行文件名（取 `/proc/<pid>/exe` 的最后一段，`/usr/bin/curl` 与 `/test/curl` 归为同一组；进程已退出或不可读时回退到内核进程名）、用户（`/proc/<pid>/status` 中的有效 UID，用本机 passwd 数据库解析为用户名，查不到时显示数字；容器进程的 UID 同样按宿主机数据库命名；进程已退出时归入 unknown user）。各页底栏的连接表列完全相同。第一列 `I/O PID` 是在这条连接上有收发的进程，`PID RX`、`PID TX` 是这些进程的 socket 字节：
- PID 页只算选中的进程，进程分组页只算组内的进程，其他页算所有进程。
- 父进程接受连接后交给子进程收发时（如 sshd），连接两端的 PID 仍是父进程，`I/O PID` 显示实际收发的子进程。

第二列 `IFACE` 是抓到这条连接的网卡，主表的 `IFACE` 汇总一行里所有连接的网卡。`IFACE` 和右侧 `HOST/SNI OR PEER` 会按终端宽度尽量显示完整网卡、Host/SNI 或地址提示；放不下的项用 `+N` 计数，并为 `+N` 预留空间。左右方向键可横向滚动表格。进程分组页的 `process` 标签列出组内的进程，按父子关系缩进；各页的进程表都有 `PPID` 列，进程详情有 `CGROUP` 行。

`TREND` 列以 30 格迷你曲线展示最近 30 秒的 RX+TX 速率：每秒一格，`▁▂▃▄▅▆▇█` 按当前可见最大值分档，零速率和无历史显示为空。块字符属于东亚宽度有歧义的字符（同 `└`、`↑`、`─`）；在把歧义字符按双宽渲染的终端里会错位，此时建议改用其他终端或仅看数字列。底栏选中行后可看到 5 分钟曲线：每秒样本按面板宽度 max 聚合，并附 `N s · avg · peak · last` 统计；该列不参与排序切换的列宽伸缩，但可以点列头按最近一秒的速率排序。顶栏从左到右依次是：
- 当前范围：`OVERVIEW` 表示多网卡合并视图，和 HTTP `Host` 域名无关；单网卡视图下显示网卡名。
- 各页的按键，当前页高亮。
- 竖线右侧是切换范围的按键，只列出当前有效的：合并视图下是 `i per interface`，按 `i` 进入当前网卡的单网卡视图；单网卡视图下是 `a overview` 和 `i next interface`，`a` 回到合并视图，`i` 换下一张网卡。

范围和页面互相独立：按 `a` 只换范围、不换页，所以在合并视图的 PID 页里按 `a` 看不到变化。按 `1`—`4` 切换 PID、来源 IP、目标 IP、协议，按 `7` 看监听端口，按 `d` 看域名（HTTP Host、TCP/QUIC SNI、代理目标、OpenSSL 进程 SNI、DNS 提示）。`0` 打开网卡诊断总览，选中网卡按 `Enter` 进入该网卡详情。

`7 PORTS` 列出当前网络命名空间的 TCP 监听 socket、未连接 UDP socket 和没有监听者却收到连接尝试的端口。每行有绑定地址、进程与服务、当前入站连接、启动后的 accept 次数、TCP accept 队列、被拒与无应答次数、前三个来源；底栏列出当前关联的入站连接。绑定 `0.0.0.0` 或 `::` 标黄，队列达到 backlog 的 80% 标红。顶部的 `ListenOverflows`、`ListenDrops` 是启动后的全局增量。`--output json` 的 `listeners[]` 提供同样数据；无监听端口的尝试带 `no_listener=true`。
指定多个 `--netns` 时，端口行按命名空间加前缀，JSON 的 `listeners[].netns` 标出所属命名空间，顶部的丢监听计数合计所选命名空间。

不指定 `--interface` 时，程序在当前网络命名空间内选择最多 8 张处于 UP 且 RUNNING 状态的接口：先按名称选择 `/sys/class/net/<name>/device` 下有设备入口的物理网卡，再用 loopback、宿主网桥、隧道等主机级虚拟接口补足；默认跳过容器 veth、Docker 子网桥和 VM tap。超过 8 张时会在标准错误输出提示未选中的名称，已选的 8 张继续采集。自动选择只决定从哪里采集报文，不要求在主页面选网卡。相同五元组和 TCP 代次的跨接口观测在整机页合为一条连接，只取一个采集点的 IP 字节，优先保留已识别的 Host/SNI。
`--netns` 可重复指定路径、`/run/netns` 中的名字、`pid:PID` 或 `container:ID`（至少 12 位十六进制前缀）；指定后只采集列出的命名空间。每个 `--interface` 名称或 glob 都在每个目标命名空间中匹配，必须在每个命名空间都有匹配；不指定接口时每个命名空间各自自动选择最多 8 张。跨命名空间的同名接口会带上命名空间名前缀，例如 `team-a:eth0`。

`--interface lo` 只让连接视图看到各命名空间的回环报文，不会采集 Pod `eth0` 上的连接；排查 Pod 出入站流量应选其 `eth0`，启动后按 `0` 核对实际采集接口，JSON 快照的 `interfaces` 也会列出它们。若同时开启 `--drops`，顶部丢包总量仍包含所选命名空间的其他接口，因此不能把总量全归因于 `lo` 上的连接。宿主机和 Pod 的接口名不同且一个显式模式不能在两边都匹配时，分别启动两次采集。

NAT 改写过的连接按 conntrack 给出的原始元组合并，从一个接口进、另一个接口出的连接方向标为 `forwarded`；conntrack 结果回来之前（通常不到一秒）两侧会各显示一行。代理、隧道改写的地址仍可能留下多个观测流，所以整机页的 IP 字节是观测值，不能作为精确整机总量。`--interface` 可重复指定、用逗号分隔，也支持带引号的 glob 模式，例如 `--interface 'veth*,br-*,docker*,vnet*,tap*'`；显式指定没有网卡数量上限，模式没有匹配时会报错。用 `ip -br link` 查看名称。交互界面按 `1` PID、`2` 来源 IP、`3` 目标 IP、`4` 协议、`d` 域名切换；多接口时按 `i` 切换接口。

显式选择超过 8 张网卡时，启动前会列出匹配名单和抓包环的最低内存占用，并要求确认。默认在独立的 systemd scope 中设置 512 MiB 总内存上限；普通用户使用自己的 systemd 用户管理器。如果抓包环加上 128 MiB 余量已接近上限，或上限超过系统当前可用内存的一半，会在启动前报错。无交互运行需加 `--yes`。可以用 `--memory-limit=1GiB` 调整上限，或用 `--memory-limit=none` 明确关闭；关闭后仍需确认或加 `--yes`。受限模式需要 `systemd-run` 和 cgroup v2，无法建立限制时不会自动改为无保护运行。达到上限时内核可能终止 socktrail，录制文件也可能不完整。

详情区默认约占半屏，提供 `conns` 和 `process` 两个标签。界面用终端主题的颜色标出选中行、连接状态和告警，含义见[界面设计](ui-design.md#配色)；设置环境变量 `NO_COLOR` 可以关闭颜色。窗口变宽时主表会展开，底栏的连接表和进程表按内容定宽；窗口变窄时保留完整列数据；用 `←/→` 或 `h/l` 横向滚动当前焦点的表格。可以用鼠标点击顶部视图、主表行、底部标签及连接；点击主表、连接表或进程表的任意列标题按该列排序，再点同一列切换升降序，当前方向标在标题旁。滚轮滚动当前列表，Shift+滚轮或水平滚轮横向滚动鼠标所在表格，拖动横向分隔线调整详情区高度。上半区聚焦时 `Tab` 依次切换顶部页面及可用的范围操作，`Shift+Tab` 回到上一个；按 `Enter` 进入底栏后，这两个键只在 `conns` 和 `process` 间切换，再按 `Enter` 回到上半区（网卡总览中 `Enter` 打开所选网卡）。`/` 过滤，`s` 恢复主表总字节/总速率排序并切换两者，`g` 控制 GeoIP，进程分组页用 `b` 切换分组，`?` 帮助，`!` 状态，`q` 退出。输入过滤词时 `q` 是普通字符，`Enter` 确认、`Esc` 清除；`Ctrl-C` 任何时候都退出。终端断开时程序会正常退出，并关闭进行中的录制；用 `nohup` 运行快照时挂断信号仍被忽略。

终端需支持 SGR 鼠标报告；退出时程序关闭鼠标报告并恢复终端。

交互界面正常退出后会打印运行时长、进程 CPU 和 RSS 的平均值与峰值、已处理 IP 包与字节总数、按运行时长计算的平均速率、采样峰值速率及丢包数。CPU 的 100% 表示占用一个逻辑核心；内存平均值按采样计算，峰值为进程最大 RSS。多网卡的包数和字节数是各接口观测值之和，同一报文可能重复计算。被 OOM 直接终止时无法打印退出摘要。

## 进程详情

查看单个进程时，按 `1` 进入 PID 页，用 `/` 输入完整 PID 并回车；也可直接点击该 PID 行。默认的 `conns` 底栏列出该 PID 关联的 TCP/UDP 连接，包含来源、目标、协议、状态、Host/SNI 和连接 IP 字节；选中连接后显示**该 PID**在此连接上的 socket RX/TX。按 `Enter` 聚焦底栏后可用方向键逐条查看，也可以用鼠标点击或滚轮切换连接。PageUp/PageDown 会在当前聚焦的主列表或连接列表中翻页。

切到 `process` 标签可看进程启动时间、父 PID、可执行文件、工作目录、命令行和环境变量；`ANCESTRY` 行沿已知父进程显示来源链，例如 `curl(300) ← bash(100) ← [sshd.service] sshd(20)`，跨 systemd 服务或容器边界时标出父进程所属的服务。多个进程用方向键或点击列表选择，环境变量用 PageUp/PageDown 或鼠标滚轮滚动。启动信息来自 `/proc`，只有进程仍在运行且启动标识匹配时才可读取；权限不足或进程退出会显示原因。来源链也使用采集期间缓存的父子关系；父进程已退出且未被缓存时以 `?PID` 结束，不代表完整启动历史。离线 PCAPNG 没有父进程资料，不显示来源链。环境变量显示的是 `/proc/<pid>/environ` 提供的启动时快照。键名包含 token、secret、passw、pwd、key、credential、auth、cookie、session 或 private 的值默认遮蔽为 `••••(字节数)`；在进程标签中按 `E` 可临时显示原文，或用 `--show-env-secrets` 从启动时显示。原文只显示在终端，不写入日志。PID 汇总可能包含未匹配到已采集连接的 socket I/O，因此连接观测 IP 字节不能直接与 PID socket 字节相加或要求相等。

交互界面把进程显示为 `PID 进程名`，例如 `1224 tailscaled`。同一 PID 在观测期内被复用时，历史行会显示 `#1`、`#2` 以便区分；内部仍以 PID 和进程启动标识分别统计。启动日期可在 `process` 详情页查看。非交互式快照保留完整 `PID@启动纳秒`，便于核对原始身份。启动时间与 `/proc/<pid>/stat` 同一基准（开机后经过的时间，挂起期间也计入），并按内核时钟节拍（通常 10 ms）取整，这样 eBPF 事件和 socket 表找到的同一进程归为一行。

## 限时快照

可以运行限时文本快照，方便留存和对照抓包：

```sh
sudo ./socktrail --interface lo --duration 15s
sudo ./socktrail --duration 15s
sudo ./socktrail --interface lo --duration 15s --port 443
```

时长从探针加载完、开始抓包时算起。快照按字节列出前 `--limit` 条连接（默认 30），已关闭的连接保留 1 分钟、其余 5 分钟没有报文后过期，不再列出，只计入过期数。

## JSON 快照

`--output json` 把同一份快照写成 JSON；实时采集时需要 `--duration`，读回文件时改用 `--read`。标准输出只有这一个文档，便于 `jq` 处理或前后对比：

```sh
sudo ./socktrail --interface eth0 --duration 30s --output json > snapshot.json
jq '.reports[0].flows[] | select(.evidence.sni) | [.source, .target, .evidence.sni, .client.name] | @tsv' -r snapshot.json
```

字段名是接口的一部分：以后只会增加字段；删改已有字段时 `version` 加一。时间用 RFC 3339，字节都是整数，没有值的字段省略。
离线读回快照额外设置顶层 `source: "pcapng"`；未录制的探针和 socket 指标不可从文件恢复。

| 字段 | 内容 |
| --- | --- |
| `version`、`netns`、`interfaces` | 格式版本（目前为 1）、第一个目标网络命名空间的 inode、采集的接口；多个 netns 时接口名含命名空间前缀 |
| `filter` | 启动时给出的进程范围和 `--filter` 连接条件；连接条件筛选 `flows[]`、由连接计算的域名汇总和失败分组，采集总量及进程、服务总量仍表示采集范围 |
| `probes.pid` | PID 探针的 `received`、`kernel_lost`、`dropped`、`invalid` |
| `probes.openssl`、`probes.socket_stream` | 各自的 `status` 行和同样的计数；OpenSSL 探针不统计 `kernel_lost`，恒为 0 |
| `probes.nat` | `status`、`lookups`、`translated`、`queue_full`、`failed`、`last_error` |
| `geoip` | 本地国家库、ASN 库加载状态和 DB-IP 署名 |
| `reports[]` | 自动选接口时一份 `scope` 为 `OVERVIEW` 的整机报告，否则每个接口一份 |
| `reports[].*` | `ip_packets`、`ip_bytes`、`capture_delivered`、`capture_dropped`、`truncated_packets`、`expired_flows`（只有单接口报告统计）、`packets_without_flow`、`pid_index_dropped`、`parse_failures`、`https_coverage` |
| `reports[].flows[]` | 按字节排序的前 `--limit` 条连接，字段见下表 |
| `reports[].domains[]` | 域名页的行：`label`、`connections`、`rx_bytes`、`tx_bytes`、`http_requests`、`unknown_pid`、`inbound`、`outbound`、`local_addresses`；本机地址取入站连接的目标或出站连接的来源 |
| `reports[].inbound_attempts[]` | 被拒或无应答的入站尝试：`source`、`ports`、`refused`、`unanswered` |
| `processes[]` | PID socket I/O：`pid`、`start_ns`、`name`、`ppid`、`cgroup`、`service`、可用时的 `container`、`rx_bytes`、`tx_bytes`，前 `--limit` 个 |
| `services[]` | 按服务汇总：`service`、`cgroup`、`processes`（进程数）、`connections`、`rx_bytes`、`tx_bytes`，全部列出 |
| `failures[]` | 最近失败的出站 TCP 建连，按原因、进程和目标分组；包含次数、首次/最近时间及连接 ID。最多覆盖内存中最近 5000 条已结束连接 |
| `listeners[]`、`listen_overflows`、`listen_drops` | 所选命名空间的 TCP/UDP 监听端口与没有监听者的尝试；多个 netns 时每项含 `netns` 名，队列与 backlog 仅 TCP 有值，后两项是所选命名空间启动后增量之和 |
| `probes.connect_result` | 内核建连结果探针的状态和已收到事件数；不可用时仍按抓包状态显示连接 |

`flows[]` 的字段：

| 字段 | 内容 |
| --- | --- |
| `id`、`end` | 自动合并的整机视图中，`id` 是本次运行内的稳定连接 ID；`end` 表示已确认结束的连接，取值为 `fin`、`reset`、`failed`、`idle` 或 `evicted`。显式按单接口输出的快照暂不分配整机 ID；`flows[]` 仍只列当前采集表内的连接 |
| `protocol`、`app`、`state`、`direction` | 与文本表格的 PROTO、APP、STATE、DIR 相同 |
| `interfaces` | 抓到这条连接的采集接口，与文本表格和界面的 IFACE 相同；网桥和它的成员口会同时出现 |
| `source`、`target`、`initiator_unknown` | 发起方与接收方；TCP 的发起方不确定时 `initiator_unknown` 为 true，两端为观测到的原始顺序 |
| `source_geo`、`target_geo` | 相应公网地址命中本地 DB-IP Lite 时的 `country_code`、`country`、`asn`、`organization`；未命中时省略 |
| `rx_bytes`、`tx_bytes`、`packets`、`first_seen`、`last_seen` | 采集点的 IP 字节与报文数 |
| `syn_rtt_us`、`rtt_us`、`rtt_source` | 抓到的握手时延，以及界面上显示的 RTT 和来源（`kernel` 或 `SYN`），单位微秒 |
| `connect_result`、`connect_latency_us` | 本机出站 TCP 建连结果（`connected`、`refused`、`timeout`、`aborted`、`host unreachable` 等）及从 SYN_SENT 到结束的微秒数；探针未观察到时省略 |
| `retransmits`、`retransmit_source` | 重传数和来源（`kernel` 或 `capture`），只对 TCP 给出 |
| `kernel_tcp[]` | 每个本机端 socket 的内核状态：`local`、`rtt_us`、`rttvar_us`、`cwnd`、`data_segs_out`、`retransmits`；有采样时还包含 `busy_ms`、`rwnd_limited_ms`、`sndbuf_limited_ms`、`delivery_rate_bps`、`app_limited` 和推断的 `limit`。时长需两次采样估算内核 HZ，首次采样可能省略 |
| `drops[]`、flow 的 `drops` | 开启 `--drops` 后，前者是内核丢包原因的全局排行，后者是归属到连接的各原因次数 |
| `diagnosis` | 有足够证据时的一条诊断结论和检查建议；依据建连结果、TCP 限制指标或开启 `--drops` 后的内核丢包原因。正常连接和证据不足时省略 |
| `client`、`server` | 两端的进程：`pid`、`start_ns`、`name`、`ppid`、`cgroup`、`service`、可用时的 `container`；`container` 含名称、运行时、Pod/namespace、Compose 项目/服务；`pid` 为 -1 表示多个进程有歧义 |
| `io[]` | 这条连接上实际收发的各进程及其 socket RX/TX 字节；与 IP 报文字节不是同一口径 |
| `dns` | DNS 流的查询、应答、失败次数和最近 8 次查询；每条记录含名字、类型、应答码、前 4 个地址、RTT 与时间 |
| `name`、`detail` | 连接名称（如 `TLS example.com`）和证据说明 |
| `evidence` | 域名证据：`kind`、`hosts`、`grpc`、`sni`、`no_sni`、`ech`、`alpn`、`ja4`、`proxy`、`proxy_via`、`proxy_client`、`proxy_authority`、`upgrade`、`encrypted_dns`、`dns`、`no_handshake`、`parse_error`、`tls_version`、`server_alpn`、`certificate`、`alert` |
| `openssl_pids`、`domain_conflict`、`nat` | OpenSSL 探针报告过 SNI 的进程、进程 SNI 与报文冲突、NAT 改写 |

`evidence.kind=dns_process` 表示名字来自同一进程在最近 5 分钟内、且仍在应答 TTL 内的 DNS 查询；`evidence.dns` 是查询名。带 ECH 时 `evidence.sni` 仍保留线上可见的外层名。

## 实时 JSON 与 LOG

`--output ndjson` 每行输出一条发生变化的连接；不指定 `--duration` 时一直运行到 Ctrl-C。它与 JSON 快照的 `flows[]` 使用相同字段，另有 `changes`：`new`、`name`、`state`、`process`、`drops`、`end` 或 `refresh`。新连接和新域名等待 2 秒，以便接收晚到的进程事件；未变化且仍进行中的连接每隔 `--refresh`（默认 60 秒）重发当前计数。连接 ID 只在本次运行内稳定。输出可以按 `--process`、`--pid`、`--cgroup`、`--container` 限定范围。

```sh
sudo socktrail --output ndjson | jq -c 'select(.changes | index("name")) | {id,source,target,name,client,server}'
sudo socktrail --output ndjson --duration 30s --refresh 10s > changes.ndjson
```

标准输出和 `--log-file` 使用后台写入，最多暂存 20000 条记录，以容纳单接口整轮刷新的短时突发。消费方持续跟不上、导致队列满时，采集循环等待输出腾出空间；正常退出时等待队列完整写出，因此消费方一直不读取也会阻塞退出。底层写入错误仍会报错退出。

交互界面按 `6` 打开 LOG 页，显示最近 5000 次连接变化，按 `b` 在变化类型、进程和失败连接分组之间切换；失败分组按原因、进程和目标合并，底栏逐条显示失败连接。LOG 的底栏显示所选连接的当前或最后一次观测详情。LOG 保存在进程内存里；启动时指定 `--log-file changes.ndjson` 可同时保存变化和定期刷新记录。文件权限为 0600，达到 64 MiB 时滚动为 `.1`，只保留这一份旧文件。

`3 DST` 页的 `CONN50`、`CONN95` 分别是当前目标组中**成功**出站 TCP 建连时延的 p50、p95；失败尝试在 LOG 页单独查看。没有成功样本时显示 `-`。

## MessagePack 与 Unix socket 订阅

`--socket` 把流式输出发到 Unix domain socket，供本机其他进程订阅；它要求 `--output ndjson` 或 `msgpack`：

```sh
sudo socktrail --output msgpack --socket /run/socktrail.sock --duration 1h
```

不带 `--socket` 时，`--output msgpack` 只是把每行换成 MessagePack 编码写到标准输出，字段与 NDJSON 完全相同，可以管交给消费方。带 `--socket` 时走的是订阅协议，见下。

`--socket-kinds` 选择 socket 上发布哪些帧，逗号分隔，默认 `stats,flow`。它是**采集端（发布端）参数**，写在启动采集进程的那条命令上，影响该 socket 上的所有订阅者，不是消费端可以按订阅者区分的过滤条件：

```sh
# 独立启动的采集进程：该 socket 上不发布任何 flow 帧，所有订阅者只能看到 stats
sudo socktrail --output msgpack --socket /tmp/socktrail-stats.sock --socket-kinds stats
```

`hello` 永远发布，没有它消费方无法确认后端会话。只订阅 `stats` 时，握手不再包含每条连接的 `flow` 快照，本机连接数很多时这能省下可观的编码与带宽。标准输出和 `--log-file` 不受这个参数影响：它们始终是裸的行流。

### 常驻服务

用 `install-service.sh` 可以把 socktrail 装成 systemd 常驻服务，让本机其他程序订阅而不必自己拉起和看管 socktrail：

```sh
task build
./install-service.sh
```

脚本按自身所在目录定位二进制和 unit，所以可以在任意工作目录下调用，不需要先 `cd` 到仓库根；用 `--binary PATH` 可以改装其他位置的二进制，`--no-enable` 只安装、不启用也不启动。它把二进制装到 `/usr/local/bin/socktrail`，把 `packaging/socktrail.service` 装到 `/etc/systemd/system` 并启用、启动；需要 root 时自动用 `sudo`，本身以 root 运行时不再套一层。已经安装的服务正在运行时，脚本不擅自重启，只在输出里提示 `sudo systemctl restart socktrail.service`，由你决定何时打断采集。unit 以 root 运行，带抓包和 eBPF 所需的能力，另加 `CAP_SYS_ADMIN` 以启用 OpenSSL、kTLS 探针和 `--netns`，并用 `LimitMEMLOCK=infinity` 允许提高 eBPF memlock rlimit。socket 默认在 `/run/socktrail/collector.sock`（`0660`，组 root）。改路径、权限、刷新间隔或采集范围用 drop-in：

```sh
sudo systemctl edit socktrail.service
```

已安装的常驻服务要调整采集参数时，用上面的 drop-in 改这个 unit，不要再启第二个实例：socktrail 默认单实例运行。确实要并发运行时加 `--allow-multiple`，并给第二个实例另选一个 socket 路径（例如 `/tmp/socktrail-stats.sock`）。

消费方在别的账号时，把 socket 目录和 socket 的组改成共享组，或让消费方以 root 运行。

### 帧协议

每帧是一个对象，用 `kind` 区分：

| 帧 | 何时发 | 内容 |
| --- | --- | --- |
| `hello` | 连接后第 1 帧 | 格式版本、采集接口、进程过滤条件、各探针状态和采集起始时间 |
| `flow` | 全量快照、之后的每条变化与定期刷新 | 包着一个 `jsonFlow`，字段与 JSON 快照的 `flows[]` 相同 |
| `stats` | 握手时一次，之后每 `--refresh` | 按进程的 socket I/O 汇总和缺口计数 |

新客户端依次收到 `hello`、当前视图中每条连接的 `flow` 帧（每条带 `changes: ["snapshot"]`，刚结束的连接带 `end`）、一份 `stats`，之后才是增量。快照与增量按同一组 `--filter` 和进程条件选择连接。`flow` 帧里的计数都是**累计值**，不是增量，消费方按 `id` 覆盖，不要求和。

进行中的连接每隔 `--refresh` 检查一次是否重发。通过 socket 订阅时，内容与上次发送相同且距上次发送不到 1 分钟的连接会被跳过，所以 `--refresh` 小于 1 分钟时，空闲连接的 `flow` 帧间隔会比 `--refresh` 长，但不超过 1 分钟加一个 `--refresh` 周期。不要因为几个刷新周期没有收到某条连接就当它已结束，应以带 `end` 的帧为准。变化事件不会被跳过；标准输出和 `--log-file` 每次刷新都照常输出。

`stats` 的 `process_io` 是不受 `--limit` 截断的完整进程列表，字段与 JSON 快照的 `processes[]` 相同。它的 `rx_bytes`/`tx_bytes` 是 `sendmsg`/`recvmsg` 的应用字节数，与连接的 IP 报文字节是两种口径，不能相加。也不能用 `flow` 帧的 `io[]` 求和代替：没有匹配到任何流的字节不在 `io[]` 里，`io_unmatched_bytes` 就是这个差额，输出进程流量时要一并说明。

用 Go 消费时按通用 map 解码即可，不需要 socktrail 的类型；完整的检查程序见 `test/streamcheck/main.go`：

```go
conn, err := net.Dial("unix", "/run/socktrail.sock")
if err != nil {
    return err
}
decoder := msgpack.NewDecoder(conn)
for {
    var frame map[string]any // kind，以及与 kind 同名的 hello、flow 或 stats
    if err := decoder.Decode(&frame); err != nil {
        return err
    }
    // 按 frame["kind"] 分发
}
```

### 权限与生命周期

socket 文件默认 `0600`，消费方要与 socktrail 同用户运行。消费方在别的账号时，用 `--socket-mode 0660` 并把 socket 放进一个共享组。帧里有域名、PID 和流量计数，不要开放给所有人。

启动时：路径上的 socket 拒绝连接（上次进程被强杀留下的）时会被替换；仍有进程监听、没有权限连接或者不是 stream socket（例如 journald 的 datagram socket）时报错退出，不动它；是一个普通文件时同样报错退出并不动它。退出时删除 socket 文件。

客户端读得太慢会被断开，不会拖慢采集；重连后重新收到 `hello` 和全量快照。
