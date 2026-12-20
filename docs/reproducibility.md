# 双构建与运行库安全更新 · Reproducibility

[Native workflow](../.github/workflows/native.yml) · [Comparison](../tools/reproducible.py) · [Update check](../tools/runtime_updates.py) · [Offline verification](supply-chain.md)

Two independent GitHub-hosted jobs per architecture build the same commit without a build cache. They use different compile parallelism and run the same GGUF smoke and refusal cases. Only the primary archive proceeds through BinaryGuard and the gateway. The rebuild job receives no primary artifact. It exports measurements and a fresh Debian index check. Both jobs share the source, toolchain, CI provider and trust assumptions.

## 比较范围

| 对象 | 核对依据 |
| --- | --- |
| 编译环境 | Debian 多架构基础镜像摘要、安装包锁摘要、已安装包与版本摘要、Ninja、链接器、编译参数、固定源码时间 |
| CLI、服务 | SHA-256、长度、独立从 ELF64 PT_NOTE 读取的 GNU Build ID |
| 单层运行时 | 每个普通文件的路径、长度、SHA-256、权限、UID 和 GID，含加载器和许可证 |
| 运行结果 | 模型摘要、固定输入生成内容的摘要、正常与三种拒绝路径的验收记录、加载快照 |
| 上次签名候选 | 同架构对照运行库、依赖图、文件体积、推理结果、扫描库身份及高风险公告集合 |

按同一架构比较。时间戳、目录元数据、层压缩、Docker 配置及镜像 ID、归档封装和签名不要求跨构建逐字节一致。原始交付仍按完整归档摘要、镜像身份和签名检查。根文件树摘要对路径及文件属性组成的 JSON 按键排序后计算。推理只覆盖固定测试输入。两个任务都依赖同一套工具链，无法排除共同的构建环境风险。

### CPU 兼容范围

固定构建时间会影响锁定版 ggml 的默认 x86 指令开关。AMD64 镜像沿用[上次构建](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/50574431336/job/156053550097)的 SSE4.2、F16C、FMA、BMI2、AVX 和 AVX2，部署前需要确认宿主支持。ARM64 关闭这六项。两端都禁用 GGML_NATIVE。门禁从 CMake 缓存复核七个开关，避免两次构建一致却同时偏离原有配置。

## 如何核验

1. 先执行[离线验签](supply-chain.md)。使用产生该候选的同一版验证器。v4 索引绑定两端的 `rebuild.json`、`reproducibility.json` 及[对照表](../contracts/rebuild-baseline.json)。对照表从 [Phase 11 已验签归档](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/50574431336)提取，依据索引中的文件摘要核对。
2. 验证器从原始归档重算测量值，对照第二个任务的记录。运行编号、尝试号、架构、提交或任一测量值不一致即拒绝。第二份二进制不随包分发，复核依赖 CI 对第二次测量来源的保证。需要独立重建时使用相同提交和原生 Linux 架构，按下方命令生成第三份记录。
3. 查看 `updates` 和 `regression`。版本或锁摘要漂移、基准推理结果变化会阻断放行。数据库变化会单独标识。公告消失不自动更改 VEX 结论。

```bash
# In a clean checkout with Docker Compose and the variables from supply-chain.md
ARCH=$(dpkg --print-architecture)
python3 -I tools/prepare_inference.py --model
python3 -I tools/release.py --jobs 3 --smoke
python3 -I tools/reproducible.py dist --arch "$ARCH" --revision "$(git rev-parse HEAD)" \
  --run "$RUN_ID:$ATTEMPT" --output build/local.json
python3 -I - "$ARCH" <<'PY'
from pathlib import Path
import json, sys
reference = Path("delivery") / sys.argv[1] / "rebuild.json"
def measurement(path):
    return json.loads(path.read_bytes())["measurement"]
if measurement(Path("build/local.json")) != measurement(reference):
    raise SystemExit("measurement mismatch")
print("Independent measurement matches")
PY
```

## 更新与解禁

[Dockerfile](../Dockerfile)依据精确摘要选择 Debian 13 基础镜像。锁文件由已验签的 APT 索引生成，每行保存 SHA-256 与包路径。下载优先使用 Debian 镜像，历史文件回退到 [Debian 快照](https://snapshot.debian.org/)。校验失败或文件不可用时停止。安装、编译和暂存均断网。固定 UTC、C 区域和 [SOURCE_DATE_EPOCH](https://reproducible-builds.org/docs/source-date-epoch/)，构建输入不依赖当前时间。

运行下面的命令生成提案。它们在临时容器中查询 trixie、trixie-updates 与 trixie-security，保留三个 InRelease 摘要。跨架构本机执行需要相应的模拟支持。正式 CI 各自在原生机器上运行。

```bash
mkdir -p build
for arch in amd64 arm64; do
  python3 -I tools/runtime_updates.py "$arch" --propose "build/$arch.proposed"
  diff -u "deploy/$arch.lock" "build/$arch.proposed" || test "$?" = 1
done
```

- 新提案只写入不存在的文件。若更新来自基础镜像，先核实新摘要并同步复核表，再用新基础镜像重新生成两份锁。同步更新快照回退日期和构建时间策略，人工审核变更。当前运行库见[清单](../deploy/runtime.json)。
- 更新检查必须在扫描前两小时内完成。正式放行及依赖解禁要求检查时间不超过 24 小时。历史重放以原扫描时点核算。新候选、构建依赖增减和上游版本回退均进入复核。
- 对照 [glibc](https://security-tracker.debian.org/tracker/source-package/glibc) 和 [GCC 14](https://security-tracker.debian.org/tracker/source-package/gcc-14) 的处理记录，逐项更新[复核依据](remediation.md)。运行完整双架构工作流、风险扫描、网关联调和签名复核。只有 main 的全部门禁通过才具备发布资格。
