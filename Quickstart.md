# TracePaper 0.7.0 · 从 main.py 开始

在仓库根目录使用 Python 3.11+ 安装。建议在独立虚拟环境里执行，首次安装依赖需要网络。

~~~sh
python -m pip install ".[server,test]"
cd examples/scoped
tracepaper scan main.py --scope related --level line --focus scoring.py --function count
python main.py 2
~~~

在示例中终端显示 `score 98`。扫描能看到 main.py、scoring.py、labels.txt，执行会写出 result.txt。每次运行独立导出 `.tracepaper/exports/run_*.trace`，路径打印到 stderr。在本地浏览器打开仓库中的 [scope-sample/report.html](scope-sample/report.html) 可浏览预先跑好的签名示例。该例是普通记录，未生成计算证明。

## 在自己的项目里使用

在项目根目录执行一次 `tracepaper scan main.py`。保存的是选择规则，启动前重新检查当前文件并冻结本次清单，避免把旧代码记到新运行上。也可以跳过首次配置，使用默认 related + process。两种入口任选一个。

**不改代码**　直接执行 `tracepaper main -- --epochs 10`，-- 后的参数交给 main.py。用 `tracepaper main --out test.trace` 指定未占用的新路径。

**保留 python main.py**　在脚本顶部、实验导入和一切有副作用的语句之前加入以下几行。若使用 from __future__，则放在其后。

~~~python
if __name__ == "__main__":
    import tracepaper as tp
    tp.autorun(__file__)

# 原有代码从这里开始
~~~

直接运行 `python main.py --epochs 10`。外层启动一次受记录的子进程。autorun 上方语句会运行两遍，实验主体只应放在它下方。入口位于子目录时从项目根目录启动并传 root="."。普通模式沿用项目目录、程序参数、终端输入和退出码，实时转发标准输出和错误流。输出经文件转发，依赖 TTY 的进度条可能变样。若没有配置见证服务，得到的是本地待签收草稿。默认不上传文件或自动投稿。

**函数调用**　可直接组合扫描、运行与审阅。

~~~python
from pathlib import Path
import tracepaper as tp

p = tp.open_project(".") if Path(".tracepaper").exists() else tp.init(".", name="Study")
report = p.scan("main.py", scope="related", level="line",
                include=["config/*.yaml"], exclude=["private", "scratch/*"],
                focus=["src/train.py"], functions=["train"], lines=["20-55"],
                interval_s=5)
print(report["files"], report["symbols"], report["print_sites"])
result = p.main(["--epochs", "10"])
r = tp.review(result.bundle.path, trust=p.cfg["trust"])
r.html(result.bundle.path.with_suffix(".html"))
~~~

## 记录范围与粒度独立选择

| 选项 | 作用 |
|---|---|
| --scope entry | 入口与手动包含的文件，适合只跟踪一个脚本 |
| --scope related | 默认。递归解析项目内导入、包初始化文件和常见文件调用的字面路径。process、function、line 还会追加 Python 探针实际看到的项目内文件 |
| --scope project | 根目录中所有未被排除、未超过单文件限制的常规文件。包含和本次运行无关的文件，请先审阅清单 |
| --include / --exclude | 追加文件、目录或通配模式，均可重复。使用项目相对路径和正斜杠。排除优先，也会读取 .traceignore |
| --level summary | 启动快照、环境、命令、退出状态、标准输出和错误流 |
| --level files | 另加选定文件的变化和结束时对照。输出新文件可用 --include "results/*" 指定 |
| --level process | 默认。在 files 之上采集 Python 读写意图、执行、进程和控制台写入来源 |
| --level function | 另加 Python 函数进入和返回事件，不保存局部变量 |
| --level line | 另加 Python 行号，可限制到指定范围 |
| --level proof | 独立的受限计算证明模式，见下节。依赖见证服务和 Triton，不支持任意 Python |
| --focus "src/*.py" | 限定函数和行事件的文件，不影响基础快照或 stdout。文件匹配基于 fnmatch，* 可跨目录 |
| --function "Model.step" | 按函数名或限定名匹配，可重复。放在 function 或 line 模式下 |
| --lines 10-25 | 只选指定行号或闭区间，可重复。与 focus、function 取交集。开启后只保留对应行事件，仍会记录基础事件 |
| --interval 5 | 每 5 秒尝试同步一次，退出时也会封段。该间隔不决定逐行采样 |
| --linux | 另需 Linux 和 strace，记录启动进程树的部分系统调用元数据 |
| --api | 默认 off。metadata、redacted、restricted 需要 SDK 的 capture_call 显式包装 |
| --platform-temp | 明确选择将段事件和涉及的版本发送给已连接的见证平台加密。普通项目默认关闭 |

再次运行 scan 会替换本项目的选择方案，旧实验及其清单不变。每份记录都包含本次选择、文件摘要、发现来源、函数与类位置、print 调用位置、扫描警告和排除统计。有签名时这些选择也受启动回执保护。可用 `tracepaper timeline PATH.trace --html review.html` 浏览本地草稿，签名包在 timeline 前提供 `--trust TRUST.json`。

## 签名和证明

先按照 README 部署独立平台，获得信任文件与作者令牌。把 TRACEPAPER_SERVER、TRACEPAPER_TRUST、TRACEPAPER_TOKEN_FILE 设为服务地址和项目外文件的绝对路径，首次执行 `tracepaper connect`。CLI 和 autorun 会在项目已绑定且地址匹配时沿用凭据。Python API 需先 s.connect(p)。执行 `tracepaper main --submit` 会提交索引摘要，完整材料仍在本地。已有本地包可在连接后用 `tracepaper sync`，再用 `tracepaper export --run RUN_ID --out signed.trace` 和 `tracepaper submit signed.trace`。单纯同步不会修改旧包。审稿人应从独立可信渠道取得平台公钥与预期投稿号。

证明模式使用原始受限脚本，不能在其中插入 autorun。设好 TRACEPAPER_TRITON，运行 `tracepaper scan score.py --scope entry --level proof`，然后 `tracepaper main --stdin 96 --submit --out proof.trace`。务必独立保留启动回执指纹。审稿人用 `tracepaper --trust TRUST.json verify-print proof.trace --start START_PIN` 核验。遇到不支持的语法会报错，不会降级为普通记录。

## 范围限制

- 静态扫描不执行作者代码。动态导入、运行时拼出的路径、外部服务与项目外文件可能缺失。第三方依赖记录包名和版本，未逐个复制系统库。项目目录外的文件、符号链接、常见凭据文件、缓存和 .tracepaper 默认不采集。排除路径不会清洗程序主动打印的内容、参数或源码硬编码的秘密。不要在参数中传令牌。
- 程序按原目录运行，保留真实写入。只在可信项目中运行。配置并非沙箱。相关文件的监测会受脚本启动和结束、系统事件合并、子进程继承环境、后台进程寿命的影响。project 模式可包含其他进程同时对目录的写入。动态访问在发现前的版本可能不可恢复。
- 默认单文件 16 MiB，--limit-mb 可设 1 至 32。选中快照总量上限 24 MiB，证据包编码后上限约 48 MiB。运行时可能因新增内容过多无法导出，可缩小范围后重跑。每次运行最多 12000 条时间线事件，超限记缺口。console.write 单次展示前 2048 个字符，原始标准流另存。大型训练建议默认 process，只对关键函数短时使用 line。
- PID、函数和行号属于探针观测值。界面显示同一进程同一源码行的文本汇总。原生扩展、关闭探针的进程以及直接写文件描述符的输出不一定能归属到具体行。普通记录和 TEMP 签名只约束已签收字节。只有通过 verify-print 的特定运行才具备受限计算证明。

