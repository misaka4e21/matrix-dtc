# matrix-dtc

从 Dendrite 迁移到 Continuwuity 的自定义工具。它以 Dendrite 的 PostgreSQL 数据库为主路径，
同时保留对 Dendrite 默认 SQLite 部署的兼容，直接生成 Continuwuity 所需的 RocksDB 列族数据、
媒体目录和一份参考 TOML 配置。

> 这是一个自定义迁移工具，不是 Continuwuity 官方支持路径。执行前请完整备份 Dendrite 数据库、
> 媒体目录和签名密钥，并在测试环境先跑一遍。

## 环境要求

- Python 3.10+
- rocksdict（写入 Continuwuity RocksDB 必需）
- PyYAML
- cryptography（自动创建管理员房间时签名事件、解析旧 Ed25519 私钥时需要）
- 读取 PostgreSQL 时优先使用 psycopg 或 psycopg2，两者都未安装时会回退到本机的 psql
  命令行工具。libpq 风格的 host=... dbname=... DSN 同样支持。

安装依赖：

    python3 -m pip install -r requirements.txt

已使用 rocksdict 0.3.29 验证 RocksDB 列族读写。若镜像源只提供 0.3.x，可直接使用
0.3.29 或满足 requirements.txt 中 >=0.3.29,<0.4.0 的版本。

## 迁移前准备

1. 停止 Dendrite 和待写入的 Continuwuity 实例。
2. 备份 Dendrite 的全部数据库、matrix_key.pem、旧签名密钥和媒体文件。
3. 准备一个全新的 Continuwuity 数据目录。工具默认拒绝写入非空目录，除非显式传入
   --force。
4. 确认 Continuwuity 的 server_name 与 Dendrite 相同。联邦身份由服务器名和签名密钥共同
   决定。
5. 确保 --database-path 及其 media/ 子目录对运行 Continuwuity 的系统用户可读写。

## 使用方式

先做一次只读演练，把所有数据在内存中转换并执行完整校验：

    python3 run_migration.py \
      --dendrite-config /etc/dendrite/dendrite.yaml \
      --dendrite-workdir /var/lib/dendrite \
      --database-path /var/lib/continuwuity \
      --dry-run \
      --report /tmp/migration-plan.json

确认报告无误后执行实际迁移并生成配置：

    python3 run_migration.py \
      --dendrite-config /etc/dendrite/dendrite.yaml \
      --dendrite-workdir /var/lib/dendrite \
      --database-path /var/lib/continuwuity \
      --config-out /etc/continuwuity/continuwuity.toml \
      --report /var/lib/continuwuity/migration-report.json

常用参数：

| 参数 | 说明 |
| --- | --- |
| --dendrite-config | Dendrite 的 dendrite.yaml 路径 |
| --dendrite-workdir | Dendrite 进程的工作目录，用于解析相对路径；默认是配置文件所在目录 |
| --database-path | Continuwuity 的 RocksDB 数据目录，媒体写入其下的 media/ |
| --config-out | 生成 Continuwuity TOML 配置的路径 |
| --store | rocksdb（默认）、memory、jsonl |
| --jsonl-out | --store jsonl 时的输出文件 |
| --dry-run | 使用内存存储，不写 RocksDB、媒体文件和配置 |
| --force | 允许写入非空目录或已有 RocksDB 目录 |
| --skip-media / --skip-e2ee / --skip-sync | 跳过对应模块 |
| --full-verify | 校验每一个 PDU，而不只是抽样 500 条 |
| --report | 输出 JSON 格式的迁移报告 |
| -v / --verbose | 显示详细进度：阶段耗时与统计增量、逐房间统计、逐媒体文件、逐项校验结果 |

## 数据库来源解析

工具按照 Dendrite 的配置规则解析数据库连接串：

- 如果 global.database.connection_string 非空，所有组件共用该 PostgreSQL DSN。
- 否则分别读取 room_server.database、user_api.account_database、key_server.database、
  media_api.database、sync_api.database。
- PostgreSQL 连接串可以是 postgresql://...、postgres://... 或 libpq 关键字 DSN。
- 兼容 Dendrite 默认配置中的 SQLite 连接串（file:roomserver.db 等）。SQLite 文件相对路径
  按 --dendrite-workdir 解析。

server_name、私钥路径和媒体 base_path 的相对路径同样按 --dendrite-workdir 解析。

## 迁移内容

| 模块 | 内容 |
| --- | --- |
| 账号 | 本地账号、停用标记、显示名、头像、管理员列表（写入生成配置的 admins_list） |
| 设备与会话 | 设备元数据、访问令牌及其反向索引、设备列表版本 |
| 账号数据 | 全局与房间账号数据；自动修复旧版 Dendrite `m.push_rules` 缺失 `pattern` 字段 |
| 推送 | Pusher、pushkey 到设备映射 |
| 3PID | 邮箱与 localpart 的双向映射 |
| 注册 | 注册令牌 |
| Appservice | app_service_api.config_files 中的注册配置及 sender 账号 |
| E2EE | 设备密钥、一次性密钥、fallback 密钥、跨签名密钥与签名合并、密钥备份、密钥变更流 |
| 房间 | 房间 ID 映射、PDU 事件、时间线计数、时间戳索引、转发极端点（forward extremities） |
| 状态 | 每个事件的「事件前状态」、房间当前状态、状态哈希映射、状态 diff 链 |
| 成员关系 | join/invite/knock/leave/ban 缓存、邀请 stripped state、加入过的用户、服务器集合 |
| 关系 | m.relates_to 索引（tofrom_relation）、线程参与者缓存（threadid_userids） |
| 别名与目录 | 本地房间别名、公开房间目录 |
| 管理员房间 | 自动创建 #admins:<server_name>、服务器用户 @conduit 加入并设为最高权限 |
| 同步辅助 | 已读回执、未读计数、to-device 消息、sync filter |
| 媒体 | 媒体元数据、MXC 映射、upload_name/Content-Disposition、文件复制到 <database_path>/media/ |

签名密钥会写入 RocksDB 的 global keypair 条目，格式为
<version>\xFF<PKCS#8 DER>。旧的验证密钥写入生成配置的 [old_verify_keys]。

## 必须人工处理的限制

### 1. 密码无法迁移

Dendrite 使用 bcrypt 存储密码哈希，Continuwuity 只验证 argon2 的 PHC 字符串，无法在不保留
明文的情况下转换。因此所有本地用户在 Continuwuity 中会创建为 shadow account：

- 已迁移的访问令牌仍然有效，现有客户端会话可以直接继续使用。
- 用户不能用旧密码重新登录。
- 管理员需要通过 Continuwuity 管理控制台执行 users reset-password <username> 为用户设置
  新密码，之后用户才能重新登录。

### 2. 管理员房间

迁移结束时工具会自动创建 #admins:<server_name> 管理员房间，房间版本为 10。房间内包含
m.room.create、@conduit 的 join 成员事件、power_levels、join_rules、history_visibility、
guest_access、name、topic 和 canonical_alias 状态事件。服务器用户 @conduit 拥有最高权限，
房间事件使用迁移后的服务器签名密钥完成哈希、签名和事件 ID 计算。

如果 Dendrite 中已经存在本地 #admins:<server_name> 别名，工具会保留已有别名并跳过新房间
创建，同时在报告中给出警告。迁移后的其他管理员通过生成的 admins_list 保持管理员身份。

### 3. 其他未迁移项

- **同步令牌不兼容**。Dendrite 客户端必须丢弃旧的 sync token，重新做一次完整同步。
- **soft-failed 事件**：Dendrite 数据库里没有持久化 soft-fail 标记，这类事件会按普通事件迁移。
- **媒体缩略图**：Dendrite 缓存的缩略图不迁移，Continuwuity 会在需要时重新生成。
- **上传文件名**：Dendrite 的 upload_name 会先做 URL 解码，再以 RFC 8187 的
  filename*=utf-8''... 形式写入 Continuwuity 的 Content-Disposition 元数据键。下载时
  Continuwuity 仍会按 MSC2702 重新计算 inline/attachment 类型并清洗文件名。
- **presence、typing、URL preview、远程服务器签名密钥缓存、离线通知历史**：不迁移，会按需
  重建或保持为空。
- **Dendrite roomserver_user_room_keys（伪 ID 相关）**：不迁移。
- **appservice 网络发布条目、Dendrite 的通知历史表**：不迁移。
- **Appservice puppet 账号**：已注册的 appservice 配置和 sender 账号会迁移，虚拟 puppet
  账号可在启动后用 appservice 管理命令补建（例如 ensure-puppets-active）。

## 校验

迁移结束后（以及 --dry-run 中）工具会执行以下校验，任何失败都会返回非零退出码：

- global version、global c、签名密钥和全部迁移标记
- 关键列族的条目数量与迁移统计一致
- 所有状态哈希都能沿 shortstatehash_statediff 的 parent 链还原，并且 SHA-256 与
  statehash_shortstatehash 的键一致
- 事件的 shorteventid_shortstatehash 引用和房间当前状态引用都是有效状态快照
- PDU JSON 结构完整（默认抽样 500 条，--full-verify 全量检查）
- 媒体元数据键格式正确，且实际文件存在于目标 media/ 目录

## 启动后的建议检查

1. 检查生成的 continuwuity.toml，特别是 database_path、allow_registration、
   allow_federation、admins_list、old_verify_keys 和反向代理/监听配置。
2. 启动 Continuwuity 并确认日志中没有数据库版本或媒体校验错误。
3. 使用旧访问令牌登录一个已迁移客户端，验证房间列表、历史消息、已读位置和 E2EE 设备列表。
4. 让管理员重置一个用户密码，验证密码登录流程。
5. 再做一次联邦收发测试和媒体上传/下载测试。

## 开发与测试

测试使用一个包含用户、设备、E2EE、房间、状态、媒体、回执和 to-device 消息的假 Dendrite
部署，覆盖完整迁移和校验逻辑：

    python3 -m unittest discover -s tests -v

主要模块：

- matrix_dtc/encoding.py：Continuwuity 数据库自定义序列化规则
- matrix_dtc/db.py：PostgreSQL（优先）与 SQLite 读取
- matrix_dtc/config.py：Dendrite 配置加载与 Continuwuity TOML 生成
- matrix_dtc/migrate_*.py：各迁移模块
- matrix_dtc/verify.py：迁移后一致性校验
- matrix_dtc/push_rules.py：m.push_rules 兼容性修复与校验
