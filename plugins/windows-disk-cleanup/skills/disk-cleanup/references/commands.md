# 执行手册

以下为 PowerShell 示例。在技能目录中运行，先核实每个变量指向的实际位置。每轮新建私有工作目录，脚本的 `--out` 必须尚不存在、父目录已存在，清理输出放在目标树外。所有路径使用本机绝对路径。报告包含私人文件名和哈希，保留在本机。

```powershell
$work = Join-Path $env:LOCALAPPDATA ("DiskCleanup-" + (Get-Date -Format yyyyMMdd-HHmmss))
New-Item -ItemType Directory -Path $work -ErrorAction Stop | Out-Null
$tool = (Resolve-Path -LiteralPath .\scripts\cleanup.py).Path
$keys = @("WeGame", "AntiCheatExpert", "ACE-", "QQMusic")
& .\scripts\inventory.ps1 -MatchText $keys -IncludeTasks |
  Set-Content -LiteralPath "$work\before.json" -Encoding utf8
python -X utf8 $tool audit --root "$env:SystemDrive\" --out "$work\system" --match WeGame --match AntiCheatExpert
```

省略 `-MatchText` 可取全量程序基线。查看 `errors` 和 `tasksRequested`。系统策略阻止运行脚本时，记录未覆盖范围，不更改执行策略。逐盘使用 `audit`，可重复指定 `--match` 进行字面子串筛查。默认 `--years 2` 按本机日历年计算。审计读取元数据，写入独立的 `summary.json`、`old.jsonl`、`matches.jsonl` 和 `coverage.jsonl`。目录含子目录，排行不要相加。硬链接或稀疏文件会使合计逻辑大小和磁盘实际占用不同。

## 创建计划

```powershell
$root = Join-Path $env:USERPROFILE Downloads
python -X utf8 $tool plan --root $root --profile downloads --years 2 --out "$work\review"
$plan = Join-Path $work 'review\plan.json'
(Get-Content -LiteralPath $plan -Raw -Encoding utf8 | ConvertFrom-Json).items |
  Select-Object id, category, bytes, relative
```

`plan` 读取候选内容算 SHA-256，可能更新访问时间，先留存审计。默认不按年龄过滤，指定 `--years` 才筛选三项时间。有保留目录时生成清单前加入 `--protect "$root\Keep"` 等选项，替换成实际存在的规范绝对路径，必须位于本轮范围内。向用户展示 `review.txt` 明细，输出的 SHA-256 对应整个 `plan.json`，须与人工审核的版本一同保留。不要重新扫描来替换已批准的清单。单独看编辑过的清单或来自第三方的摘要不能证明授权。

| --profile | 允许的目标根与候选 |
|---|---|
| web | 本机 LocalAppData 下 Google/Chrome/User Data、Microsoft/Edge/User Data、Quark/User Data、Steam/htmlcache、EpicGamesLauncher/Saved 内的特定 Chromium 缓存文件，至少一小时未新建或写入 |
| temp | 实际 TEMP，目录名 Temp 或 Tmp，超过七天的指定十六进制名称 .tmp 文件 |
| diagnostics | LocalAppData 下 AMD/PPC、CrashDumps、UAGame/Saved/Logs 的特定日志、转储，至少三十天 |
| qqmusic | 已核实的 QQMusicCache，或 Roaming 下 Tencent/QQMusic 的少量专用缓存 |
| downloads | 名为 Downloads、下载或 BaiduNetdiskDownload 的本地普通下载目录，排除受保护项和已识别的未完成下载 |
| leftovers | 卷根下 WeGame、WeGameApps 或 AntiCheatExpert 目录中的 .log、.tmp、.cache、.dmp 文件，先确认产品已经卸载 |

仅处理普通文件。跳过重解析点、脱机文件、硬链接、隐藏、系统和只读文件。不要为绕过限制而重命名目录。不要对不可信的或仍有人并发改动的目录执行操作。程序占用检查仅覆盖已知进程名。执行时仍要确保相关程序退出。

## 按清单执行

默认计划使用 `recycle`。明确授权直接永久删除时，生成计划时加 `--mode permanent`，审阅对应摘要与 ID，无法在执行时切换模式。按用户授权填写下列变量。

```powershell
$approved = Read-Host '输入已审核清单的 SHA-256'
python -X utf8 $tool apply $plan --confirm $approved --ids 1 3 --out "$work\result"
```

`--ids` 后列出具体编号。只有已授权整份清单时才用 `--all`。Windows 提示无法放入回收站时取消，不要确认永久删除。只对成功回收并核实的文件生成 `receipt.json`。回收后用户另行指定要彻底删除时，先审核回执的原始 ID 与 `summary.json` 中的 `receipt_sha256`。永久删除不能通过回收站恢复，也不提供介质安全擦除。

```powershell
$receipt = Join-Path $work 'result\receipt.json'
$confirmedReceipt = Read-Host '输入已审核回执的 SHA-256'
python -X utf8 $tool purge $receipt --confirm $confirmedReceipt --ids 3 --out "$work\purged"
```

退出码 0 表示命令完成，审计仍应查看覆盖盲区。1 或 2 表示输入不合法、拒绝执行或存在跳过及待复查项。检查 `actions.jsonl` 和 `summary.json`。每项独立操作，中断不会回滚已执行项。停止后先对照已记录项目与实际文件，不要重放整批。复跑原来的 `inventory.ps1` 参数写入 `after.json` 并对照关键服务状态、原路径、保留项和各盘容量。

## 断点复核

版本 1.1 开始，`apply` 和 `purge` 会在首次操作前保存 `baseline.json`，包括审核摘要、选中的 ID 和可用容量。使用相同的计划或回执、审核时保存的摘要和本轮操作目录执行以下命令。输出必须是新目录。

```powershell
python -X utf8 $tool reconcile $plan --confirm $approved --run "$work\result" --out "$work\recheck"
```

查看 `reconciled.jsonl`、`summary.json` 和 `report.md`。日志与现状均能证明完成时才标记成功。缺少执行记录且文件仍与原清单一致的项目为 `pending`。原件变化、结果不明或缺少成功日志时原路径已消失的项目为 `review`。残缺的末行单独标注。复核不执行删除，不会为缺失的回执补造授权。保留已经完成的结果，只有重新核实后才能继续处理仍获授权的未完成项。
