# TracePaper 0.7.0 · 可验证的 print

项目扫描、范围选择与 main.py 直接启动请先阅读 [Quickstart.md](Quickstart.md)。

**本包是研究原型。** 支持公开输入和受限 Python 程序。审稿人在本地使用 Triton VM 检查 STARK 证明，无需执行作者的 Python 脚本。平台提供启动授权、顺序签收、可选的 TEMP 加密与文件托管，不判断科研结论。

## 最快体验

解压，进入 TracePaper-0.7.0 目录。用 Python 3.11+ 创建独立虚拟环境。首次安装需要下载 Python 依赖。源码与 wheel 都包含 SDK 和服务端。下面的命令还会启用服务端及测试依赖。单独安装 wheel 需要自行获取对应 Triton CLI。

Windows PowerShell

~~~powershell
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install ".[server,test]"
$env:TRACEPAPER_TRITON = (Resolve-Path .\tools\triton-cli.exe).Path
& .\.venv\Scripts\python.exe examples/verify_sample.py
& .\.venv\Scripts\python.exe examples/proof_demo.py my-demo
& .\.venv\Scripts\python.exe -m pytest tests -q
~~~

Linux x86-64

~~~sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ".[server,test]"
chmod +x tools/triton-cli
export TRACEPAPER_TRITON="$(pwd)/tools/triton-cli"
python examples/verify_sample.py
python examples/proof_demo.py my-demo
python -m pytest tests -q
~~~

样例命令 verify_sample.py 只验已有包。可追加一个不存在的 HTML 输出路径。proof_demo.py 会在指定的新目录生成独立密钥、启动回环服务、模拟客户端断开见证服务、生成证明、恢复连接、补交和核验。不要把 my-demo 整个目录给别人，里面有私钥。实际投稿只交 .trace 和投稿编号，公钥、启动指纹需要由可信的独立渠道提供。

## 如何判断

- **PRINT_VERIFIED** 表明所选运行的源码、公开输入和 stdout 原始字节满足 print-u32/1 语义，且通过签名和计算证明核验。样例是 96 + 2，输出为 `score 98\r\n`，含 Windows 换行。
- 证明的范围只包括这一个入口脚本和指定输入下的输出。签名覆盖快照摘要。文件版本、TEMP 续写、主机执行时间、是否存在其他运行、传入 96 是否符合现实分别审阅。输入或代码如果本来就在造假，仍可能有有效证明。固定写 `print(99)` 的代码会如实显示出来。
- 作者可以复制离线状态或删除原件。被更改的字节无法沿用原有签名及证明通过核验。证明不区分真实物理进程和等价计算，也不能证明哪个版本先写入了离线 TEMP。签名和证明系统、编译器与核验实现均有信任假设，本项目未独立审计。公开的源码、输入和日志没有保密性。
- 使用独立取得的公钥和启动指纹，才能防止用另一份有效运行整体掉包。样例将这些材料一起提供仅为方便测试。务必使用审稿人自己信任的核验程序，勿运行作者提供的程序、安装包或核验器。普通 verify 遇到证明运行返回 3，必须使用 verify-print。

## 正式运行

由独立的平台管理员执行 `tracepaper-server init --state witness`，然后执行 `tracepaper-server serve --state witness --port 8771`。默认监听回环地址，跨机器使用受控 HTTPS 代理。对作者分发各自独立的令牌，可由管理员运行 `tracepaper-server account --state witness` 创建。通过独立渠道分发 trust.json，严禁将 private.json、temp.key、注册数据库或 owner.token 放入实验目录或投稿包。

作者的 Python 代码示例。需将 TRACEPAPER_TRITON 指向可信 CLI 的绝对路径，另设置 TRACEPAPER_TOKEN。项目目录 lab 内放置 sample/score.py 的副本，首次用 init，后续用 open_project。

~~~python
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
~~~

授权指纹是平台签发的 start 回执摘要，启动时可由平台或独立观察者记录。作者可以在拿到启动授权后离线生成证明。待网络恢复后再 sync、export 和 submit。默认 submit 仅登记索引。platform_temp=True 会传送这段捕获的事件和所涉及的文件内容，请先检查敏感信息。可选调用 `s.archive(sub.id, bundle.path, upload=True)` 发送整份明文证据包。授予审稿人权限后用 `s.download(sub.id, into="copy.trace")` 获取。体积上限约 48 MiB，含编码开销。

审稿人可直接运行下列命令，其中 START_PIN 替换为独立保存的启动指纹。--source、--stdout 是可选的额外逐字节比对，跨平台不要转换行尾。成功返回 0，失败返回非零。审稿人无需连接服务端。

~~~sh
tracepaper --trust trust.json verify-print paper.trace --start START_PIN --source score.py --stdout stdout.txt
~~~

Python 方法为 `r = tp.review("paper.trace", trust="trust.json")`，然后 `r.verify_print(run_id, expected_start=pin)`。成功后 `r.html("review.html")` 会显示本地核验结果。查看历史可用 `list(r.timeline(run_id))`，按记录事件恢复文件可用 `r.restore_at(run_id, 3, into="event3")`。HTML 是静态预览，任何人都可以编辑，不能替代核验。

## 证明边界和实现

print-u32/1 使用 UTF-8 源码。支持 32 位无符号整数、单变量赋值、加减乘及其增量赋值、显式列表或元组的 sum、int(input()) 和默认格式的 print。print 支持多个参数、字符串字面量、整数与多行。所有中间整数须在 0 到 4294967295 内。源码上限 16 KiB，输入至多 128 项，最多 512 个编译字。超出范围、中间值越界、导入、任意函数调用、浮点、循环、文件和外部 API、PyTorch、CUDA 均不在证明范围内。用普通 p.run 可以记录更广泛的程序，但不会产生 PRINT_VERIFIED。

受信任的 printproof.py 将限制过的语法树编译为固定虚拟机的公开指令序列。printvm.tasm 执行指令并产生整数及文本字节标记。上下文摘要覆盖启动回执、源码字节摘要、入口、标准输入与换行约定。核验端根据已签名快照独立编译，检查完整公开输入、固定 VM 程序摘要与声明格式，核对输出标记按约定渲染的字节和 stdout 时间线，调用独立的 Triton CLI 核验证明。受信任部分包含源码到公开指令的转换及输出渲染，未形式化证明它们与完整 CPython 等价。

每 5 秒同步是默认调度，完全不作为密码学判据。TEMP 用平台签发的授权标识连接各段。断网时本地只保存待传的加密帧，平台签收后再用服务密钥加密并返回带签名的密文摘要。APPENDED 表示延续先前授权的段，SEALED 表示已经封存。两个标签都不推断实际联网持续时间。单次断网后提交的段也可能为 SEALED。

## 工具来源

tools/ 内含 [Triton CLI v4.0.0](https://github.com/TritonVM/triton-cli/releases/tag/v4.0.0) 的未修改 Windows 和 Linux x86-64 可执行文件及 Apache-2.0 许可。可用 [Triton VM 指令文档](https://triton-vm.org/spec/instructions.html) 对照程序。可执行文件 SHA-256 在 printproof.py 中固定。Windows 和 WSL Linux 上均执行了 25 项测试，样例也跨系统验过。若未设置 TRACEPAPER_TRITON，两项依赖虚拟机的测试会跳过。

