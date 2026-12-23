# TracePaper

**论文里写了 99。哪一版代码，用了什么输入，在哪一行打印出了这个数？**

TracePaper 是一个 Python 实验记录与审阅原型。作者在自己的机器上运行实验，把选定的代码版本、文件变化、进程事件和终端输出打包成一份 `.trace`。独立平台可以签收记录，审稿人可以离线验签、查看时间线，并对一小类程序核验计算证明。

[快速上手](Quickstart.md) · [普通实验样例](scope-sample/) · [计算证明样例](sample/) · [信任边界](#信任边界) · [MIT](LICENSE)

## 从一个加分项说起

仓库里有一个可以亲手查的例子。终端显示 `score 98`。只看输出，很容易把 98 当成答对的题数。沿着记录往回找，会看到三件事。

| 审阅顺序 | 看到的证据 | 能解释什么 |
| --- | --- | --- |
| 1. 找到输出 | [main.py](examples/scoped/main.py#L10) 的 `print("score", value)` | 打印的是变量 `value` |
| 2. 追到计算 | [scoring.py](examples/scoped/scoring.py#L3) 的 `return hits + bonus` | 分数里还有一项加分 |
| 3. 对照输入 | [labels.txt](examples/scoped/labels.txt) 的两个数是 95 和 1，[入口](examples/scoped/main.py#L9) 从命令行取到 2 | `95 + 1 + 2 = 98`，原始合计是 96 |

如果论文把 98 写成 99，审稿人可以直接指出论文与这份记录不一致。如果论文写的就是 98，审稿人仍然要问，加的两分符合指标定义吗？如果根本没交对应记录，这个数字就缺少可核查的支持。单凭缺件无法判定作者造假。

这也是项目的起点。作者往往在 AutoDL、实验室服务器或自己的电脑上跑实验，投稿时只留下整理好的代码和结果表。Git 能保存提交过的版本，却很难单凭一次提交知道某条输出对应哪份工作区、哪组参数。我们想把**论文中的一个数字和一次具体运行放在一起审阅**，同时让平台无需承担训练算力。

## 先看一份记录

使用 Python 3.11 或更新版本，在已激活的虚拟环境中执行。已有本地仓库时，跳过前两行。

```sh
git clone https://github.com/XianzheMeng/TracePaper.git
cd TracePaper
python -m pip install ".[server,test]"
tracepaper --trust scope-sample/trust.json verify scope-sample/main.trace
tracepaper --trust scope-sample/trust.json timeline scope-sample/main.trace --html review.html
```

打开本地的 `review.html`，对照上面的加分项检查。也可以直接在浏览器中打开仓库自带的 [静态报告](scope-sample/report.html)。HTML 可以任意编辑，正式审阅时应从原始 `.trace` 重新生成。示例公钥随样例一起分发，只用于练习。

普通样例的 `verify` 同时给出几项不同结论。

| 检查项 | 样例结果 | 解释 |
| --- | --- | --- |
| `integrity` | `VERIFIED` | 清单、启动与结束回执、结果声明的签名一致 |
| `lineage` | `VERIFIED` | 已声明的依赖关系能在包中找到，未声明的依赖仍可能缺失 |
| `time` | `UNVERIFIED` | 平台知道签收时间，无法据此确认进程执行时间 |
| `execution` | `UNVERIFIED` | 单靠本机提供的记录无法独立确认执行过程 |
| `source` | `UNVERIFIED` | 数据来源需要独立证据 |

## 自己跑一遍

```sh
tracepaper --root examples/scoped scan main.py --scope related --level line --focus scoring.py --function count
tracepaper --root examples/scoped main --out demo.trace -- 2
tracepaper timeline demo.trace --html demo.html
```

预期看到 `score 98`。这次会在示例目录写入 `result.txt`，在仓库根目录生成本地草稿 `demo.trace` 和报告 `demo.html`。重复运行请换用新的输出路径。没有连接独立平台时，草稿没有平台背书。

`scan` 保存选择规则，每次启动时重新生成清单。**范围和粒度可以分开选**。

| 选项 | 选择方法 |
| --- | --- |
| 记录哪些文件 | `entry` 选入口，`related` 默认跟随项目内关联文件，`project` 扫描整个项目中符合条件的文件 |
| 记录多细 | `summary` 保留快照和标准流，`files` 加文件变化，默认 `process` 加进程与读写事件，`function` 和 `line` 再记录函数与行号 |
| 聚焦关键部分 | `--include`、`--exclude`、`.traceignore` 控制文件，`--focus`、`--function`、`--line` 限制细粒度事件 |
| 验证受限计算 | `proof` 走单独的证明流程，适用范围见下文 |

如果习惯直接运行 `python main.py 2`，可以像 [示例入口](examples/scoped/main.py) 一样，把以下代码放在实验导入及有副作用的语句之前。外层会启动一个受记录的子进程，放在这段代码上方的语句可能执行两次。

```python
if __name__ == "__main__":
    import tracepaper as tp
    tp.autorun(__file__)
```

更多用法见 [Quickstart.md](Quickstart.md)，包括 Python API、离线补交、Linux 系统调用记录和筛选选项。普通运行会在原目录产生真实写入，只对你信任的项目运行。

## 一份记录怎样从作者到达审稿人

```mermaid
flowchart LR
    A[扫描入口和输入] --> B[本地记录进程、文件和输出]
    B --> C[本地待传段]
    C -->|联网同步或重连补传| D[见证服务检查顺序并签收]
    D -->|返回签名回执| E[作者导出 .trace]
    E --> F[审稿人离线核验]
    G[独立取得的平台公钥与预期编号] --> F
```

1. **启动。** 作者选择入口、参数和文件范围。连接平台的运行可以先取得绑定本次快照与配置的启动回执。若要锁定某一次运行，应由独立方在启动时保存该回执的指纹。
2. **记录。** 客户端按内容摘要保存文件版本，记录可观察的进程事件、标准输出和错误流。设备密钥对包含序号、前一段摘要等信息的记录签名。设备处于作者控制之下。
3. **签收。** 客户端默认每 5 秒尝试同步，断网期间继续在本地积累待传记录。服务端检查提交顺序和摘要关联，用平台私钥签发回执。平台不运行训练脚本，也不替审稿人判断指标是否合理。
4. **投稿。** 作者导出含清单、内容和回执的 `.trace`，提交索引摘要，给出投稿编号。完整文件可由作者另交，也可以选择托管。**公钥负责验签，复核材料保存在 `.trace` 里。**
5. **复核。** 审稿人通过独立渠道取得公钥、预期投稿编号以及需要锁定的启动指纹，用自己信任的核验器检查原包，再对照论文、输入和代码。若公钥和指纹也完全由作者提供，就无法排除整套材料被替换。

### 故意断网五分钟，改完再传呢？

设平台最后一次签收的是第 10 段。断网后，作者的机器先记录了输出 98，重连时只提交一份写着 99 的第 11 段。如果平台在这期间没有收到任何能约束原内容的证据，它看到的信息与“第 11 段最初就写着 99”完全相同。平台无法区分这两种历史。把同步间隔改成一秒，或预先发放一次写入授权，都没有补上缺失的观测。

`platform_temp=True` 可以让平台接收事件和相关文件版本，加密封存并返回签名回执。`APPENDED` 表示延续已有授权，`SEALED` 表示平台已封存收到的材料。两者都无法证明离线期间从未改写草稿。**签收后再改受签内容，验签时会发现内容和原回执不符。签收之前发生过什么，仍需独立证据。**

## 信任边界

| 审稿人担心的情况 | 这版能查什么 | 还缺什么 |
| --- | --- | --- |
| 另一个程序从工作区外改了项目文件 | 如果目标文件在监测范围内，可能留有变更事件和前后版本 | 文件事件可能合并，短暂替换后恢复可能漏掉，也未必能确定写入者 |
| 评估前换掉同名权重 | 小文件若被纳入快照，可以对照其摘要和保存的版本 | 默认单文件上限 16 MiB，大权重可能完全缺失。即使拿到权重，也要另查训练来源和评估时实际加载的版本 |
| 代码里加一分、写死 99，或使用泄露的测试集 | 在已保存的代码和输入中查找加分、常量、数据划分逻辑 | 计算完全一致也可能使用了不合规的数据，仍需审查数据来源与实验设计 |
| 运行中改了 `.venv` 里的 `torch` 或 `sklearn` | 可以查看环境信息和外部导入名 | 默认排除虚拟环境，没有对第三方实现逐文件验哈希。同名、同版本无法排除修改，启动时比一次也覆盖不了中途变化 |
| 外部 API、原生扩展或 GPU 影响了输出 | 可以查看已记录的调用点、显式包装的 API 事件和标准流 | 看见调用代码无法还原远端当时的响应，也无法证明底层设备实际执行的计算 |
| 作者只提交了最好的一次 | 可以审阅已提交的那一次 | 没有整个实验集合的独立登记，就无法确认是否漏报其他运行 |

普通记录有容量限制。单文件上限可调到 1–32 MiB，选中快照总量上限 24 MiB，编码后的证据包约 48 MiB，每次运行最多记录 12,000 条时间线事件。先看 [扫描清单示例](scope-sample/scan.json)、警告和缺口，再决定证据够不够。只有记录到的版本才有机会恢复。

## 能否直接证明一条 print？

对一小类计算可以。仓库里的[第二个样例](sample/score.py)刻意把问题缩小到一个公开输入和四行代码。

```python
correct = int(input())
bonus = 2
score = correct + bonus
print("score", score)
```

普通记录告诉我们客户端报告了什么。这个例子还可以验证，在 `tracepaper.print-u32/1` 约定下，给定源码、输入 `96` 和 Windows 换行，输出字节确实为 `score 98\r\n`。若把输出改成 99，原证明就无法通过。若代码从一开始就写着 `print(99)`，它也可以获得与之相符的证明，审稿人仍然要读代码。

在 Windows 或 Linux x86-64 的仓库根目录执行 `python examples/verify_sample.py`。脚本会对照 [启动指纹](sample/start.txt)、源码和[原始输出](sample/stdout.txt)，使用仓库附带的 Triton CLI 核验 [score.trace](sample/score.trace)，不执行作者的 Python 脚本。成功时显示 `PRINT_VERIFIED`。可附加新路径，如 `python examples/verify_sample.py proof-review.html`。

### 证明究竟覆盖什么

[编译器](tracepaper/printproof.py)把受支持的语法树转成公开指令。[固定虚拟机程序](tracepaper/printvm.tasm)执行这些指令并产生输出标记。核验器从已签快照独立编译，检查虚拟机程序摘要、公开指令和绑定启动指纹、入口、源码摘要、输入与换行约定的上下文，再核验 STARK 证明并逐字节比较渲染后的输出。

- 支持无符号 32 位整数、赋值、加减乘、显式列表或元组的 `sum`、`int(input())` 和默认格式的 `print`。中间整数也不能越界。
- 源码最多 16 KiB，输入最多 128 项，编译结果最多 512 个字。浮点、循环、导入、文件、网络、PyTorch 和 CUDA 均超出范围。
- 公开输入和输出可见。该证明只约束计算关系，无法证明物理主机、真实执行时间、输入来源或某个 Python 进程确实启动过。编译器和输出渲染器属于信任基础，尚未与完整 CPython 做形式化等价验证。项目未经独立安全审计。

## 部署独立见证服务

管理员在实验目录之外保存密钥与数据库。以下示例在本机演示，正式使用时应由独立方控制服务和密钥，并通过受控 HTTPS 代理提供跨机访问。

```sh
tracepaper-server init --state ../witness
tracepaper-server account --state ../witness
tracepaper-server serve --state ../witness --port 8771
```

给每位作者单独发放令牌，通过独立渠道分发 `trust.json`。不要分享 `private.json`、`temp.key`、数据库或 `owner.token`。普通项目设置 `TRACEPAPER_SERVER`、`TRACEPAPER_TRUST` 和 `TRACEPAPER_TOKEN_FILE` 后，在项目根目录执行 `tracepaper connect`，然后运行 `tracepaper main --submit`。离线补交步骤见 [Quickstart.md](Quickstart.md#签名和证明)。

### 带计算证明的投稿示例

把 [score.py](sample/score.py) 复制到新建的 `lab` 目录，将平台公钥文件放在当前目录，并设置作者令牌环境变量 `TRACEPAPER_TOKEN`。先按下节配置 `TRACEPAPER_TRITON`。首次创建项目用 `tp.init`，后续使用 `tp.open_project`。证明脚本中不插入 `autorun`。

```python
import os
import tracepaper as tp

s = tp.login("http://127.0.0.1:8771", trust="trust.json", token=os.environ["TRACEPAPER_TOKEN"])
p = tp.init("lab", name="Paper", trust=s.trust)
s.connect(p)
run = p.run_proven("score.py", stdin=[96], on_authorized=print, platform_temp=True)
p.sync(retry=False)
bundle = p.export("paper.trace", runs=[run])
sub = s.submit(bundle, project_id=p.id)
print(sub.id, p.start_pin(run))
```

授权指纹是平台签发的 start 回执摘要，启动时可由平台或独立观察者记录。作者可以在拿到启动授权后离线生成证明。待网络恢复后再 sync、export 和 submit。默认 submit 仅登记索引。platform_temp=True 会传送这段捕获的事件和所涉及的文件内容，请先检查敏感信息。可选调用 `s.archive(sub.id, bundle.path, upload=True)` 发送整份明文证据包。授予审稿人权限后用 `s.download(sub.id, into="copy.trace")` 获取。体积上限约 48 MiB，含编码开销。

审稿人可直接运行下列命令，其中 START_PIN 替换为独立保存的启动指纹。--source、--stdout 是可选的额外逐字节比对，跨平台不要转换行尾。成功返回 0，失败返回非零。审稿人无需连接服务端。

```sh
tracepaper --trust trust.json verify-print paper.trace --start START_PIN
```

Python 方法为 `r = tp.review("paper.trace", trust="trust.json")`，然后 `r.verify_print(run_id, expected_start=pin)`。成功后 `r.html("review.html")` 会显示本地核验结果。查看历史可用 `list(r.timeline(run_id))`，按记录事件恢复文件可用 `r.restore_at(run_id, 3, into="event3")`。证明运行请使用 `verify-print`，普通 `verify` 遇到证明运行会返回退出码 3。

## 跑通演示和测试

使用已安装 `.[server,test]` 的虚拟环境。以下命令先为测试和证明生成器指定工具路径。

Windows PowerShell

```powershell
$env:TRACEPAPER_TRITON = (Resolve-Path .\tools\triton-cli.exe).Path
```

Linux x86-64

```sh
chmod +x tools/triton-cli
export TRACEPAPER_TRITON="$(pwd)/tools/triton-cli"
```

然后在任一系统执行以下命令。

```sh
python examples/verify_sample.py
python examples/proof_demo.py my-demo
python -m pytest tests -q
```

[proof_demo.py](examples/proof_demo.py) 在一个尚不存在的目录中创建临时见证服务，演示启动授权、客户端断开连接、生成证明、重连补交和离线核验。不要分享整个 `my-demo` 目录，其中包含服务端私钥。0.7.0 在 Windows 上配置 Triton 后实测 25 项测试通过。未配置时部分测试会跳过。

## 从哪里读代码

| 问题 | 实现 | 可运行的检查 |
| --- | --- | --- |
| 哪些文件进了包，输出如何定位到行？ | [scope.py](tracepaper/scope.py)、[probe.py](tracepaper/probe.py)、[recording.py](tracepaper/recording.py) | [test_scope.py](tests/test_scope.py) |
| 谁保存授权、签收和封存记录？ | [remote.py](tracepaper/remote.py)、[server.py](tracepaper/server.py) | [test_vault.py](tests/test_vault.py) |
| 审稿人怎样离线看时间线和回执？ | [review.py](tracepaper/review.py)、[viewer.py](tracepaper/viewer.py) | [test_system.py](tests/test_system.py) |
| 给定代码和输入，如何核验输出？ | [printproof.py](tracepaper/printproof.py)、[printvm.tasm](tracepaper/printvm.tasm) | [test_print.py](tests/test_print.py) |

## 发布材料前

`.trace` 是可读取的 JSON 证据包，文件内容使用 Base64 编码。TEMP 的加密保护不会让最终导出的证据包自动保密。检查源码、命令行参数、日志、数据集授权和个人信息。即使排除了密钥文件，程序仍可能把秘密打印出来。发现敏感内容时应先修正采集范围或程序，再重新运行、签收和导出。

## 许可证

TracePaper 自有代码与文档采用 [MIT 许可证](LICENSE)。`tools/` 中随附的 Windows 和 Linux x86-64 可执行文件来自 [Triton CLI v4.0.0](https://github.com/TritonVM/triton-cli/releases/tag/v4.0.0)，保留上游的 [Apache-2.0 许可证](tools/LICENSE)和[说明](tools/Triton-README.md)。可执行文件的 SHA-256 摘要见 [printproof.py](tracepaper/printproof.py)。
