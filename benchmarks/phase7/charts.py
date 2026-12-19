"""Small, standalone SVG report. No browser, plotting package or network required."""
from html import escape
from statistics import median

NAVY, INK, MUTED, GRID = "#102b40", "#15334a", "#52697d", "#dce6ec"
BLUE, TEAL, AMBER = "#376bc4", "#007f74", "#df9842"


def chart(data, summary):
    env, soak = summary["env"], summary["soak"]
    out = ['<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="1200" '
           'viewBox="0 0 1200 1200" role="img" aria-labelledby="title desc">',
           '<title id="title">ModelShield · 本地推理性能</title>',
           '<desc id="desc">三条路径启动、输入长度、并发拒绝、延迟分布、内存和请求耗时</desc>',
           '<style>text {font-family:system-ui,"PingFang SC","Noto Sans CJK SC",sans-serif;'
           'font-variant-numeric:tabular-nums} rect,polyline {shape-rendering:geometricPrecision}</style>']
    add = out.append

    def text(x, y, label, size=15, color=INK, weight=400, anchor="start"):
        add(f'<text x="{x:.1f}" y="{y:.1f}" text-anchor="{anchor}" font-size="{size}" '
            f'font-weight="{weight}" fill="{color}">{escape(str(label))}</text>')

    def box(x, y, w, h, fill, r=0):
        add(f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="{r}" fill="{fill}"/>')

    def line(points, color, width=2):
        path = " ".join(f"{x:.1f},{y:.1f}" for x, y in points)
        add(f'<polyline points="{path}" stroke="{color}" fill="none" stroke-width="{width}"/>')

    def panel(n, title, note):
        x, y = 32 + 578*(n % 2), 153 + 300*(n//2)
        box(x, y, 558, 281, "white", 14)
        text(x+22, y+35, title, 20, INK, 650)
        text(x+22, y+61, note, 14, MUTED)
        return x, y

    def bars(n, heading, note, items):
        x, y = panel(n, heading, note)
        maximum = max(1, max(value for _, value, _ in items))
        for i, (label, value, color) in enumerate(items):
            top = y+96+i*58
            text(x+22, top+16, label)
            box(x+139, top, 289, 20, "#eaf1f5", 4)
            box(x+139, top, 289*value/maximum, 20, color, 4)
            text(x+530, top+16, f"{value:,.1f} ms", 15, INK, 600, "end")

    box(0, 0, 1200, 1200, "#eef3f6")
    box(0, 0, 1200, 132, NAVY)
    text(32, 40, "PHASE 07    •    " + summary["version"], 16, "#8bddcf", 600)
    text(32, 91, "本地推理性能与稳定性", 33, "white", 700)
    text(1165, 52, f'{env["arch"]}    /    CPU · 4 线程    /    {env["profile"]}', 17, "white", 500, "end")
    text(1165, 90, f'Qwen2.5 0.5B · Q4_K_M     输出 16 token     连续请求 {env["soak"]:,} 次',
         16, "#b8d9e4", 400, "end")

    paths = summary["paths"]
    bars(0, "进程启动至就绪", f'每条路径 {env["rounds"]} 次新进程 · 中位数 · 未清空系统文件缓存',
         [(name, paths[key]["startup"]["ready_ms"]["p50"], color) for name, key, color in
          (("原始句柄", "raw", BLUE), ("加密包", "sealed", TEAL), ("常驻 HTTP", "http", NAVY))])
    bars(1, "输入长度与首 token 延迟", "同一常驻模型 · 引擎内部计时中位数 · 不含网络传输",
         [(key+" token", values["ttft_ms"]["p50"], TEAL) for key, values in summary["inputs"].items()])
    x, y = panel(2, "同步并发与繁忙拒绝", "蓝绿为成功，橙色为繁忙 · 右侧为拒绝率和每秒成功数")
    for i, (level, values) in enumerate(summary["pressure"].items()):
        top = y+89+i*45
        share = values["success"]/values["total"]
        text(x+22, top+15, level+" 路")
        box(x+80, top, 268*share, 18, TEAL)
        box(x+80+268*share, top, 268*(1-share), 18, AMBER)
        text(x+427, top+15, f'{values["busy_pct"]:.1f}%', 15, INK, 600, "end")
        text(x+534, top+15, f'{values["successful_rps"]:.2f} 次/s', 15, MUTED, 400, "end")

    def plot(n, title, note, points, xlabels, color, digits):
        x, y = panel(n, title, note)
        left, bottom, width, height = x+95, y+232, 426, 137
        low, high = min(points), max(points)
        pad = max((high-low)*.07, .05)
        low, high = max(0, low-pad), high+pad
        for tick in (0, .5, 1):
            yy = bottom-tick*height
            text(left-11, yy+5, f"{low+tick*(high-low):.{digits}f}", 13, MUTED, 400, "end")
            line([(left, yy), (left+width, yy)], GRID, 1)
        for pos, label in xlabels:
            text(left+pos*width, bottom+26, label, 13, MUTED, 400, "middle")
        coords = [(left+width*i/max(1, len(points)-1), bottom-height*(v-low)/(high-low))
                  for i, v in enumerate(points)]
        if len(coords) == 1:
            box(coords[0][0]-3, coords[0][1]-3, 6, 6, color, 3)
        else:
            line(coords, color, 2.4)

    latency = [row["ms"] for row in data["soak"]]
    values = soak["latency"]
    quantiles = "  ·  ".join(f"P{n}  {values['p'+n]:.1f} ms" for n in ("50", "95", "99")
                            if values["p"+n] is not None)
    plot(3, "完整 HTTP 响应延迟分布  /  ms", quantiles, sorted(latency),
         [(0, "最小"), (.5, "中位"), (.95, "95%")] if len(latency) >= 20 else [(0, "最小"), (1, "最大")],
         BLUE, 1)
    size = soak["rss_kib"]["block"]

    def blocks(key, factor):
        return [median(row[key]/factor for row in data["soak"][i:i+size])
                for i in range(0, len(latency)-size+1, size)]

    rss = blocks("rss_kib", 1024)
    labels = [(0, "起始"), (.5, "请求顺序"), (1, "结束")]
    plot(4, "服务驻留内存  /  MiB",
         f'每 {size} 次取中位数 · 首尾差 {rss[-1]-rss[0]:+.2f} MiB · 描述符峰值 {soak["fds"]["maximum"]}',
         rss, labels, TEAL, 2)
    plot(5, "连续请求的响应时间  /  ms", f'每 {size} 次取中位数 · 实验持续 {soak["duration_s"]:.1f} 秒',
         blocks("ms", 1), labels, BLUE, 2)
    box(32, 1053, 1136, 96, NAVY, 14)
    recovery = summary["recovery"]
    timeout = recovery["timeout"]["occupied_ms"]
    disconnect = recovery["disconnect"]["idle_ms"]
    text(54, 1090, "故障恢复", 19, "white", 600)
    text(54, 1122, f'各 {timeout["n"]} 次 · 中位数', 14, "#b8d9e4")
    for x, label, value in [(285, "10 ms 预算下的服务占用", timeout["p50"]),
                            (620, "断开至观测到空闲", disconnect["p50"]),
                            (900, "断连后下一次完整响应", recovery["disconnect"]["next_ms"]["p50"])]:
        text(x, 1086, label, 15, "#b8d9e4")
        text(x, 1126, f"{value:,.2f} ms", 26, "#8bddcf", 600)
    text(32, 1181, "单机回环测试  /  非流式 HTTP  /  生成与繁忙拒绝分别统计  /  各图纵轴独立", 14, MUTED)
    add("</svg>")
    return "\n".join(out) + "\n"
