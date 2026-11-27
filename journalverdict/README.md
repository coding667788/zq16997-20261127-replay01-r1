# journalverdict

隔离设备上的**双追加日志本地安全锁裁决引擎**。仅依赖 Python 3.12 标准库，
在 Windows 上以隔离模式（`python -I`）运行，不读取任何第三方包或环境变量。

它解决的问题：一台与外界弱连接的设备用两份追加日志维护每个对象的安全状态，
日志可能遇到尾部截断、坏校验、整域不可读与断电；恢复时**绝不靠“简单多数”猜测**
哪条同世代分叉是真实提交，而是枚举所有合法恢复世界，只在权限于全部合法世界中
一致时才放行，并把已对外发布的回执当作必须解释的事实。

---

## 1. 数据模型与安全状态

每个对象记录四个要素（`journalverdict/policy.py::ObjectState`）：

| 字段 | 含义 |
| --- | --- |
| `gen` | 世代号，每次已提交的 ACL/锁变更加一 |
| `acl` | 当前访问控制表：主体 → 权限集合 |
| `lock` | 作用域锁持有者（只有它能发起变更提案） |
| `revoked` | 不可逆吊销的令牌代号集合（只增不减） |

另含 `roles`（指定审批角色 → 审批人集合）与 `quorum`（所需独立审批人数）。

- **BOOT 帧**：对象的创世帧，建立 gen-0 状态，免审批。
- **PROPOSAL 帧（J1）**：持久提案，必须由当前锁持有者发起，且针对当前世代与
  当前前驱摘要；带自引用稳定摘要 `digest`。
- **APPROVAL 帧（J1）**：合成签批记录，HMAC-SHA256 合成签名，无真实 PKI。
- **TOKEN_ISSUE 帧（J1）**：令牌代号 → 主体的映射。
- **COMMIT 帧（J2）**：持久提交，引用同世代提案、完整前驱摘要与计算出的 effect。
- **RCPT 帧（J2）**：本地回执；一旦发出即成为必须被恢复解释的已发布事实。

两份逻辑日志：**J1** 放提案/签批/令牌签发，**J2** 放 BOOT/提交/回执。
每个逻辑日志镜像到若干**物理域**；任一物理域可整体死亡（其全部镜像一起不可读）。

## 2. 帧格式与可识别、不可修复的损坏

固定大小扇区（默认 512 字节，一帧一扇区，零填充）：

```
magic "JVRD" | version | ftype | journal | reserved | seq(8) | plen(2)
| canonical-JSON payload | HMAC-SHA256(32) | CRC32(4)
```

- 规范化编码（`canonical.py`）：键排序、紧凑分隔，保证摘要与键序无关。
- 解析器（`frames.py::parse_sector`）区分 `TRUNCATED` / `BAD_CRC` /
  `BAD_MAGIC` / `BAD_SIG` / `BAD_JOURNAL` / `UNKNOWN_KEY` / `EMPTY`。
- 前缀重建（`topology.py`）在第一个不可读帧处**停止**，绝不跨越空洞，
  也绝不尝试修复；诊断里给出域、日志、扇区下标与原因。
- 同一日志的多个镜像前缀按“帧摘要序列”去重；恢复搜索的世界按状态快照去重。

## 3. 授权规则（不可被写路径改造改变）

1. 只有当前 `lock` 持有者能提案；提案世代必须等于当前世代。
2. 每个提案需要 `required_roles` 中角色成员给出的、彼此独立的合成签批，
   去重后达到 `quorum`。
3. **去重与冲突按稳定审批人 + 对象世代处理**（`policy.evaluate_approvals`）：
   - 同一审批人对同一 `(object, gen)` 的重复签批只计一次；
   - 同一审批人内容相互冲突的两条签批**互相作废**并报 `APPROVAL_CONFLICT`；
   - 提案人不得同时充当审批人；不在指定角色内的签批被拒。
4. 提交的 effect 必须与依据前驱状态和提案操作算出的 effect 完全一致，
   否则报 `EFFECT_MISMATCH` 丢弃。
5. 提交必须引用**同世代**且完整的前驱摘要（哈希链）。首个提交锚定 BOOT。
6. 令牌吊销不可逆：令牌一旦进入某世界的 `revoked`，该世界内其所有权限拒绝。

## 4. 合法恢复世界与裁决（`recover.py`）

1. 物理读取所有存活镜像，重建并去重前缀，合并成按摘要索引的帧集合。
2. 为每个对象构建可证明提交的 DAG；授权无法证明的帧被丢弃并给诊断。
3. 枚举 DAG 上每条可达路径（包括在分叉前停下）——每个都是一个**合法世界**，
   世界按规范化状态快照去重（`MAX_WORLDS` 上限保护）。
4. **回执是强制事实**：任何无法用该世界实际包含的提交解释的回执都会淘汰该世界。
   若所有世界都无法解释全部回执 → `NO_LEGAL_WORLD`，所有查询 `NO_WORLD_DENY`，
   并在 `contradiction` 中暴露矛盾。
5. 跨全部存活合法世界对每个查询分类：
   - 全部允许 → `DETERMINED_ALLOW`，附**最少证据**（帧基数量最少、再按摘要字典序）；
   - 全部拒绝 → `DETERMINED_DENY`，同样附最少证据；
   - 有分歧 → `DIVERGENT_DENY`（保持拒绝），附允许侧与拒绝侧两个世界的对照；
   - 无合法世界 → `NO_WORLD_DENY`。
   令牌单独给出 `TOKEN_LIVE_EVERYWHERE / TOKEN_REVOKED_EVERYWHERE /
   TOKEN_DIVERGENT_DENY`。

两个同世代分支并存时，系统不会用帧数量选边；可选择任一合法前缀，
但所有已发布回执都必须被解释（见 `examples/demo_fork.py`）。

## 5. 断电模型与崩溃注入（`engine.py` / `crashspace.py`）

三类断电现象及其组合都被建模：

- **部分帧写入**：扇区物理截断或 CRC 损坏；写路径立即停止，逻辑序列号不前进，
  其后帧不写、回执不发（`PartialWrite`）。
- **重复持久提交**：同一密封帧重试后写入两次（按摘要去重，语义幂等）。
- **先出本地回执后丢广播**：回执仍是必须解释的事实，远端观察者可能永远收不到。

崩溃点空间（`enumerate_crash_points`，已去重、有界）分两族，不混合：

- 族一：单个物理域死亡 × 重复提交(2) × 广播丢失(2)；
- 族二：部分帧（提案/审批/提交/回执 4 阶段）× 截断/坏 CRC(2) × 广播丢失(2)。

两个安全不变量（对每个崩溃点重启后校验）：

1. **不放宽**：崩溃前已发布（有持久回执）的效果，恢复后不得从拒绝变允许；
   未完成事务回滚到旧前缀是合法的，不算放宽。
2. **不丢回执**：每条已发出的回执都能在合法世界包含的提交中得到解释。

5 个物理域时共枚举 37 个崩溃点，样例场景全部 `safe=true`。

## 6. 写路径改造菜单与最低代价（`writeplan.py`）

授权规则固定，只改变持久写入的**放置与顺序**。目录最多 18 个候选动作、
5 个物理域（当前目录 15 个动作）。计划按 `(动作数, 动作 ID 字典序)` 排序，
首个可行解即最低持久化代价，平局严格按动作 ID 序列。

每个逻辑帧有 0/1/2/3 份镜像放置选项；先用 O(1) 结构约束（每类帧至少双镜像、
回执跨双域）预过滤，再对候选跑完整崩溃枚举。可行性同时要求：

- 通过全部崩溃点的两个安全不变量；
- **预置合法事务必须完成**：其提交在任一单域故障后仍存活于合法世界。

样例的最低计划是**双镜像**方案（9 个动作、14 次扇区写）；单副本变体被判定
不可行（无法在单域死亡后保留提交/回执），三镜像变体可行但代价更高。

## 7. JSON CLI

```powershell
# 运行所有 unittest（隔离模式，约 <1 秒）
python -I run_tests.py

# 由场景生成合成扇区束（manifest + 每域 j1/j2 二进制）
python -I run_jv.py build examples\scenario.json --out examples\synthetic\bundle1

# 前缀重建 + 合法世界裁决
python -I run_jv.py recover examples\synthetic\bundle1

# 在线提交模拟（可注入单个崩溃点）
python -I run_jv.py simulate examples\scenario.json --crash examples\crash.json

# 枚举全部声明崩溃点并给出安全证明
python -I run_jv.py crashproof examples\scenario.json

# 最低持久化写路径搜索 + 改造菜单
python -I run_jv.py writeplan examples\scenario.json

# 打印候选动作目录与菜单
python -I run_jv.py menu
```

所有命令向 stdout 输出单个 JSON 文档；失败也以结构化 JSON 返回（退出码 2）。

## 8. 独立小例

```powershell
python -I examples\demo_recover_faults.py   # 死域 / 截断 / 坏 CRC 三类故障恢复
python -I examples\fault_enum.py            # 小例独立故障枚举（逐崩溃点对照表）
python -I examples\demo_fork.py             # 同世代分叉：分歧拒绝 + 回执定分支
```

## 9. 目录结构

```
journalverdict/
├── journalverdict/          # 包：canonical/frames/topology/policy/recover/
│                            #     engine/crashspace/writeplan/storage/cli
├── tests/                   # unittest（帧、策略、前缀去重、分叉、崩溃、写计划）
├── examples/                # 场景 JSON、崩溃 JSON、三个独立演示脚本
│   └── synthetic/           # 生成的合成扇区束
├── run_tests.py             # 隔离模式测试入口
├── run_jv.py                # 隔离模式 CLI 入口
└── README.md
```

## 10. 去重点与边界（检查器承诺）

- 镜像前缀按摘要序列去重；合法世界按状态快照去重；崩溃点按 ID 去重；
  写计划按动作 ID 序列去重。
- 上限：候选动作 18、物理域 5、合法世界 `MAX_WORLDS=5000`。
- 损坏只识别、不修复；整域死亡与其镜像一起不可读；无合法世界时一律拒绝。
