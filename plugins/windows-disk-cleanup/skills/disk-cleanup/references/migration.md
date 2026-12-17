# 应用用户数据迁移与回退

仅在用户要求改变应用数据位置时使用。优先核实应用的保存位置设置。下面的 NTFS 联接方案保留原路径，切换后经过原路径的读写落到目标盘。目标盘应长期在线且盘符稳定。

## 适用条件

- Windows 本机 CPython 3.12+，两个位置均在固定 NTFS 卷。先备份重要数据。选择可信、其他用户不能随意改写的目录。按应用逐个操作，确认目标盘容量、权限和卷身份，确认没有跨用户 ACL、云同步或文件系统元数据保真需求。
- 源是当前用户 LocalAppData 或 Roaming 下的特定应用数据子目录。单独核实安装目录、草稿、配置、歌曲下载、模组部署等范围。例如剪映的用户数据需与安装文件分开，网易云音乐另设的下载目录不会随用户数据自动迁移，Vortex 的下载档案与已部署模组也分属不同位置。
- 选择全新的目标目录，父目录已存在。不得将源、目标、备份或报告相互嵌套。若源已有联接，先查看实际指向，不要再经由原入口复制或删除数据。系统盘路径仍可见不能证明占用仍在系统盘。
- 先保存未完成工作并正常退出应用、托盘、后台写入进程。按已核实的进程名重复指定 `--owner`，列出所有数据写入者。脚本检查给定名称，无法识别未申报的进程。无法停止写入时暂停。拒绝重解析点、硬链接、备用数据流、安装组件和不支持的属性。普通文件按内容和修改时间验证，保留空目录，目标继承父目录权限，不克隆 ACL、创建时间和全部 NTFS 元数据。

## 逐步执行

在技能目录内运行，先设置 `$work` 为应用数据之外的私有工作目录。示例每个阶段都用新目录，替换为本次已核实的实际路径与进程。每个阶段输出 `baseline.json` 和成功时的 `state.json`、`result.json`。摘要与对应状态文件绑定。遇到非零退出码先检查状态和 `error.json`，不得将命令连成自动清理链。

```powershell
$move = (Resolve-Path -LiteralPath .\scripts\migrate.py).Path
$src = Read-Host '已核实的应用用户数据目录'
$dst = Read-Host '目标盘上的新目录'
$owner = Read-Host '应用进程文件名'
python -X utf8 $move plan --source $src --target $dst --owner $owner --out "$work\plan"
```

1. **计划**。核对源、目标、进程、空目录、文件数量和总字节数，保存原件身份和 SHA-256。此步骤会读取内容，未复制、切换或删除资料。
2. **复制与比对**。核准后将计划摘要传给 `copy`。只创建新目标，复制时不覆盖。重新检查原件和目标中每个文件的路径、大小、修改时间和 SHA-256。若目标是本轮被中断的完整复制，可用 `verify` 代替 `copy` 检查同一计划和实际目标，保留不匹配的两侧。不得用未知目标冒充本轮副本。

```powershell
$planHash = Read-Host '核准的计划摘要'
python -X utf8 $move copy "$work\plan\state.json" --confirm $planHash --out "$work\copy"
```

3. **切换与核验**。审阅复制阶段的 `verified` 结果。确认应用未重启且已获切换授权，再将源同盘重命名为唯一的旧副本，建立联接并写入一次性探针，核实目标接收写入。记录旧副本路径。若创建失败且原路径仍为空，程序将尝试改回原名。使用 `check` 复核联接和两份内容，此时不会删除旧副本。

```powershell
$copyHash = Read-Host '已核实的复制状态摘要'
python -X utf8 $move switch "$work\copy\state.json" --confirm $copyHash --out "$work\switch"
```

```powershell
$routeHash = Read-Host '已核实的切换状态摘要'
python -X utf8 $move check "$work\switch\state.json" --confirm $routeHash --out "$work\check"
```

4. **决定是否保留旧副本**。默认保留，报告此时原盘尚未释放相应空间。只在用户明确同意永久清理已经验证的旧副本，且两侧都未变时，才可传入 `check` 生成的 `checked` 状态、相应的摘要和单独的删除参数。逐文件复核，逐项记录，目录仅在为空时移除。原入口和目标不得作为删除对象。

```powershell
$checkedHash = Read-Host '明确批准清理旧副本后输入核验状态摘要'
python -X utf8 $move retire "$work\check\state.json" --confirm $checkedHash --delete-verified-backup --out "$work\retire"
```

## 回退与中断

- 需要回退且旧副本完整时，先退出应用。以 `rollback` 代替清理旧副本。传入本轮 `switch` 或 `check` 的状态和摘要。回退仅移除经确认的联接并恢复原目录名，目标副本保留。源已被重命名但联接未建成时，可用本轮已验证的 `copy` 状态回退。原位置如出现未知新目录，停止，不覆盖。
- 任一侧已变化时保留两份，先核对和合并新写入的资料。清理旧副本中途出错，先看 `actions.jsonl`、剩余旧文件和目标，不重放原操作。旧副本已经清理时，不存在原地撤销，需要将目标当前内容重新复制、核验后再切回。
- 在应用关闭时完成校验，之后视授权正常启动核对主界面和原有内容，复查联接和盘符。未运行实际应用时仅报告文件及路由状态。

```powershell
$stateHash = Read-Host '已核实的切换状态摘要'
python -X utf8 $move rollback "$work\switch\state.json" --confirm $stateHash --out "$work\rollback"
```
