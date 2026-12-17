# Windows 磁盘清理 · Codex 插件

[![Windows tests](https://github.com/JulesYu777/codex-windows-disk-cleanup/actions/workflows/windows.yml/badge.svg)](https://github.com/JulesYu777/codex-windows-disk-cleanup/actions/workflows/windows.yml)
[![MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

先看哪些文件占空间，再决定动哪几项。**默认只读，执行时只认审核过的清单和编号。** 可以先把文件移入回收站，之后只永久删除其中指定的几项。工具在本机运行，不需要第三方 Python 包。

A local Windows plugin for Codex. Audit disk use, review an exact file list, then recycle selected files and verify the results. Includes standalone Python and PowerShell tools.

## 安装

需要 Windows 10/11、本机固定磁盘、Python 3.12 或更新版本、PowerShell，以及支持 `codex plugin` 的 Codex CLI。推荐在普通用户会话下使用。先阅读[技能说明](plugins/windows-disk-cleanup/skills/disk-cleanup/SKILL.md)和[脚本](plugins/windows-disk-cleanup/skills/disk-cleanup/scripts)。

```powershell
codex plugin marketplace add JulesYu777/codex-windows-disk-cleanup --ref v1.1.0
codex plugin add windows-disk-cleanup@jules-disk-tools
codex plugin list --marketplace jules-disk-tools
```

新开一个本地 Codex 对话，选中 `Windows 磁盘清理`，或使用 `$disk-cleanup`。安装只添加插件，无后台任务。插件分发使用 [Codex 仓库市场](https://developers.openai.com/plugins/build/plugins)，没有提交到官方公共插件目录。

已固定在 v1.0.0 的用户可先用文末两条命令移除旧版插件和市场，再执行上方命令。不要在迁移或清理进行中更换版本，保留已有清单和回执。

## 第一次使用

> 用 $disk-cleanup 只读检查系统盘和其他固定盘。按大小列出缓存、旧日志、两年前的下载和软件使用线索。保留音源库、预设和项目。先给清单，不要删除。

确认明细后可以继续同一对话。示例中的编号只对当时展示的清单有效。

> 只把上份下载清单中的第 1 和第 3 项放进回收站，保留其他文件。完成后核对原路径和可用空间。

> 只把刚才第 3 项从回收站永久删除。核对回执，确保第 1 项还在。

如需把应用数据迁到其他固定磁盘，可单独提出以下要求。

> 先查看应用自带的保存位置设置。若要保留原路径，请核实应用已退出，列出迁移计划和回退办法，暂不复制或删除。

## 能做什么

| 场景 | 如何处理 |
|---|---|
| 多盘审计 | 输出完整目录表、子目录前 30、文件前 50 和每层未覆盖的访问错误。保留原有 `measure_tree.py --root … --output …` 入口。 |
| 系统基线 | 记录系统版本、固定卷、工具文件版本与六项关键服务。区分可重建临时数据、需单独确认的资料和默认保留项。 |
| 应用数据迁移 | 复制到新目录，逐文件比对 SHA-256，核对空目录和写入路由。可在数据未变化时回退。默认保留原件。 |
| 中断复核 | 执行前保存基线和选择范围。对照中断日志与现存文件，区分已完成、待处理和待核实，生成本地 Markdown 报告。 |
| 闲置筛查 | 按创建、修改、最后访问三项时间筛选。结合系统安装日期、访问时间策略、预取、进程和服务复核。时间戳不能证明软件无人使用。 |
| 系统盘 | 为受支持的浏览器缓存、过期临时文件、AMD 历史日志和崩溃转储分别生成计划。诊断记录需要单独决定。 |
| QQ 音乐 | 区分播放、歌词、封面、网页及应用缓存，保留歌单、登录资料和下载设置。 |
| 下载资料 | 支持本地 Downloads、下载、BaiduNetdiskDownload，展示相对路径、字节数和编号。音源、预设和配置有内置保护规则，可追加明确的排除路径。 |
| 软件、游戏和驱动 | 对照卸载登记、启动项、进程、服务和驱动。通过 Windows 或原厂入口卸载。以 WeGame 和 AntiCheatExpert 为例说明如何核实归属与残留。脚本不强拆驱动或改写注册表。 |
| 逐项复查 | 复查文件身份、时间、大小、SHA-256 和占用。回收后用原始 ID、路径和内容摘要核验，单独报告索引残留，绝不清空整个回收站。 |

## 独立运行

也可在代码仓库根目录用 PowerShell 试做一次只读审计。以下命令只向新报告目录写入结果。

```powershell
$skill = ".\plugins\windows-disk-cleanup\skills\disk-cleanup"
$out = Join-Path $env:LOCALAPPDATA ("DiskCleanup-" + (Get-Date -Format yyyyMMdd-HHmmss))
python -X utf8 "$skill\scripts\cleanup.py" audit --root "$env:USERPROFILE\Downloads" --out $out --years 2
Get-Content -LiteralPath "$out\summary.json" -Encoding utf8
```

如果下载位置已重定向，请改为真实绝对路径。详见[命令与输出](plugins/windows-disk-cleanup/skills/disk-cleanup/references/commands.md)和[保护范围](plugins/windows-disk-cleanup/skills/disk-cleanup/references/scenarios.md)。

| 阶段 | 本地证据 | 对目标文件的影响 |
|---|---|---|
| `audit` | summary.json、old.jsonl、matches.jsonl、coverage.jsonl | 仅取元数据 |
| `plan` | review.txt、plan.json、excluded.jsonl | 读取候选内容计算摘要，可能更新最后访问时间 |
| `apply` | actions.jsonl、summary.json，成功回收时另有 receipt.json | 只处理已核准编号，默认移到回收站，可为明确授权的永久删除另建计划 |
| `purge` | actions.jsonl、summary.json | 仅永久删除回执中复核成功的指定文件，无法从回收站恢复 |
| `reconcile` | reconciled.jsonl、summary.json、report.md | 复核本轮结果，不自动重试 |

参阅[系统盘审计和分级](plugins/windows-disk-cleanup/skills/disk-cleanup/references/assessment.md)及[应用迁移和回退](plugins/windows-disk-cleanup/skills/disk-cleanup/references/migration.md)。独立工具 `migrate.py` 适用于当前用户 AppData 下的普通应用数据和本机 NTFS 卷。它会拒绝安装组件、已有联接、占用、额外数据流等情况。切换后目标盘需保持可用。只有单独核准并清理旧副本后，原盘才会释放对应空间。

## 使用边界

- 先备份重要资料。保护规则覆盖常见路径与格式，自定义目录应显式传入 `--protect`。核实本地下载没有云端同步，关闭相关程序，避免并发移动文件。遇到 Windows 提示将绕过回收站时请取消。
- 清单摘要用于发现变动。使用自己刚刚检查过的本地计划和回执，拒绝来源不明的清单或命令。操作逐项完成，失败不会自动回滚，永久删除也不等于安全擦除。
- 个人清单、路径、软件名称和内容哈希保存在所选报告目录。脚本没有联网、遥测或自动上传功能。只向对话提供必要的汇总，提交问题前先脱敏。不要把完整报告加入版本库。

## 开发与验证

在 Windows 仓库根目录运行以下命令。测试在临时目录生成样本，覆盖路径越界、目录联接、硬链接、占用、同大小改写、保护路径、清单校验、逐项选择、中断复核、迁移失败及回退。回收站操作在自动化测试中使用模拟对象，不会清空或遍历真实回收站。

```powershell
python -X utf8 -m unittest discover -s tests -v
```

卸载本插件时执行 `codex plugin remove windows-disk-cleanup@jules-disk-tools`，再执行 `codex plugin marketplace remove jules-disk-tools`。已有本地报告仍由你保管。

[MIT License](LICENSE)
