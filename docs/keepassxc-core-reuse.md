# KDA 密码库核心复用清单

[本轮迭代事项](keepassxc-iteration.md) · [CLI 范围与权限](keepassxc-cli-reuse.md) · [Browser 页面与交接](keepassxc-browser-reuse.md)

对照 本轮迭代前的 KDA 版本、[上游版本锁](../keepassxc/upstream.json)、[原生构建清单](../keepassxc/CMakeLists.txt#L81) 与 [KeePassXC 2.7.12 源码](https://github.com/keepassxreboot/keepassxc/tree/2.7.12/src)。以下区分已编入、运行时可用及计划工作。「已编入」只表示列入构建源文件，不能据此宣称生产功能可用。

## 1. 当前边界

| 现有实现 | 可以保留 | 还要补什么 |
|---|---|---|
| [ChildSession.cpp](../keepassxc/ChildSession.cpp) | 解锁、元数据、占位符解析、登录、OTP、连接器内部取值、文件摘要 | `create` 与 `write_url` 仅在测试宏下开放。提取可投产的写入逻辑，测试解锁、模拟确认参数留在测试程序中 |
| [VaultCollection.cpp](../keepassxc/VaultCollection.cpp) | 按库隔离、延迟打开、部分失败、分页快照、空闲释放 | 写入后刷新受影响会话和分页版本。并发任务不能共用失效对象 |
| [PasswordChange.cpp](../keepassxc/PasswordChange.cpp) | 新建库、主密码更换、加密备份、摘要复核、重新打开验证 | 将文件级保护提取给普通条目写入复用。网站改密不调用主密码更换流程 |
| [MacBroker.cpp](../keepassxc/MacBroker.cpp) | 浏览器私有通道、库与条目绑定、字段按需发放、公开消息校验 | 当前网站操作读取现有条目。增加操作 ID、候选版本、当前密码和新密码的独立用途，公开响应仍不含秘密 |
| [Linux 服务](../kdbx_ai/linux_service.py) 和 [连接器存储](../kdbx_ai/connector_store.py) | 分离服务用户、受控连接器、配置校验、备份和文件所有者检查 | C++ 的 `.kdbx-ai.lock` 与 Python 的隐藏 `.lock` 使用不同名字和锁机制。统一所有 KDA 写入方，保留 Linux 特有的系统凭据入口 |

## 2. 上游源文件清点

覆盖锁定版本 [src/core/](https://github.com/keepassxreboot/keepassxc/tree/2.7.12/src/core) 中全部 34 个顶层 `.cpp` 文件。表中省略后缀。另列所需的格式、密码学、密钥、浏览器和 SSH 模块。

| 编号 | 文件 | 当前构建 | 复用决策 |
|---|---|---|---|
| C01 | `Database`、`Metadata`、`FileWatcher` | 已编入 | 复用打开、加密写入、库设置、回收站、历史限制和外部改变提示。最终提交仍需文件版本检查 |
| C02 | `Entry`、`Group`、`EntryAttributes`、`CustomData`、`ModifiableObject` | 已编入 | 复用 UUID、组树、受保护字段、标签、引用、变更跟踪、历史。写入时仅改变指定字段，保留未知元数据 |
| C03 | `EntryAttachments`、`AutoTypeAssociations` | 已编入 | 保证编辑及历史恢复时无损往返。通用附件管理待定，不开启系统级 Auto-Type |
| C04 | `PasswordGenerator`、`PasswordHealth` | 已编入 | 复用随机密码和强度评估。校验长度、字符集、必需字符、禁用字符及不可能约束。生成值仅进入受保护存储和指定消费通道 |
| C05 | `Totp`、`Base32`、`Clock` | 已编入 | 复用种子解析、配置校验、编码、时间窗口与验证码生成。补录入、轮换及注销流程 |
| C06 | `TimeInfo`、`TimeDelta` | 已编入 | 复用创建、修改、过期及历史时间。时钟变化不得影响按持续时间计算的空闲释放 |
| C07 | `Alloc`、`Config`、`Tools` | 已编入 | 保留 Core 必需的内存、设置和通用辅助实现。核对敏感副本生命周期，不自动导入桌面端个人设置 |
| C08 | `EntrySearcher`、`DatabaseStats` | 未编入 | 选择性适配安全元数据筛选、过期与统计。禁止检索受保护值后再过滤输出，命中数量本身也会泄漏信息 |
| C09 | `PassphraseGenerator`、`Resources` | 未编入 | 复用长口令生成和必要词表加载，校验词表版本、许可、打包和缺失处理。不引入整套 GUI 资源 |
| C10 | `UrlTools` | 未编入 | 对照 URL 规范化和多个站点 URL 语义，复用必要纯函数。与桌面端 `browser/BrowserService.cpp` 的候选排序及最终接收方复核分开 |
| C11 | `Merger`、`HibpOffline` | 未编入 | 双库合并、自动同步、离线泄漏库待定。文件冲突检测、弱密码和重复密码报告不依赖它们 |
| C12 | `HibpDownloader`、`NetworkManager`、`MacPasteboard` | 未编入 | 不引入自动下载、在线密码查询或剪贴板。连接器的业务请求由各自适配器处理 |
| C13 | `Bootstrap`、`InactivityTimer`、`SignalMultiplexer`、`Translator` | 未编入 | 不直接采用桌面启动、全局活动计时、信号和翻译栈。保留按库计时、平台事件和固定协议错误码 |

### 配套模块

| 编号 | 上游目录与入口 | 处理方式 |
|---|---|---|
| C14 | `format/KeePass2Reader`、`KeePass2Writer`、`Kdbx3*`、`Kdbx4*`、`KdbxXml*`、`streams/` | 已编入读写与校验所需组件。用合成库验证格式、加密设置、附件、图标、引用和未知属性。写入需要更高格式时先明确报告，禁止静默降级或丢字段 |
| C15 | `crypto/Crypto`、`CryptoHash`、`Random`、`SymmetricCipher`、`crypto/kdf/`、`keys/CompositeKey`、`PasswordKey`、`FileKey` | 复用现有密码学和密钥组合。KDF 参数读取、校验及人工变更保留。文件密钥已编入，完整无人值守 Key File 流程待定。不得丢弃未知解锁因素。现有硬件占位实现不代表支持 YubiKey |
| C16 | `browser/BrowserService.cpp`、`Entry::resolveMultiplePlaceholders`、`Entry::hasReferences` | 借用 URL 匹配用例。原生内部解析允许的凭据引用，处理循环、越界、歧义、回收站来源。禁止将秘密引用展开到公开标题、URL、日志或错误。连接器 JSON 继续按字面值读取 |
| C17 | `sshagent/OpenSSHKey.cpp`、`SSHAgent.cpp`、`KeeAgentSettings.cpp` | 评估复用解析、密钥标识及限时生命周期。保留对现有 KeePassXC SSH 条目的兼容性。不得将私钥导出给调用者、自动加载到全局 agent 或清除用户的其他身份 |
| C18 | `thirdparty/zxcvbn/`、上游 [tests/](https://github.com/keepassxreboot/keepassxc/tree/2.7.12/tests) | 复用强度数据和测试向量。引入新组件时核对编译依赖、许可和版本，不把整套桌面应用作为运行时依赖 |

## 3. 所有写入共用的流程

1. 用库 ID 和条目或组 UUID 精确定位，拒绝重复 UUID、非法路径、意外符号链接和错误的库版本。新增操作由原生端分配 UUID。写请求带操作 ID 和预期修订，幂等记录随数据持久化。
2. 所有 KDA 写入方共用一个按库串行的原生写入口。加锁后重新核对文件身份、摘要和内存快照。已被 KeePassXC 或其他进程改写时返回冲突，不能用旧对象整库覆盖。
3. 在可丢弃的工作副本上修改。复用 [Entry::beginUpdate / endUpdate](https://github.com/keepassxreboot/keepassxc/blob/2.7.12/src/core/Entry.cpp#L1089-L1116)。一次实际编辑产生一个逻辑版本，无变化或重试不额外写历史。提交前检查库的历史条数和大小限制，不能依赖可能被裁剪的历史作为唯一恢复来源。
4. 需要恢复保障的变更先保留加密备份。将新库写到同目录受限临时文件，保留所有者和限制性权限，验证可重新打开及预期变更。替换前再次核对原文件，完成原子替换、持久化和回读。KDA 的进程锁不能约束不遵守该锁的外部编辑器，必须保留冲突与恢复路径。
5. 成功后更新摘要、会话、条目修订和分页快照。失败时丢弃工作副本，若不能确定替换是否完成则重开核对操作记录。禁止仅因客户端超时就重复写入。等待浏览器或网络响应期间不要持有数据库写锁。
6. 主密码、网站密码、Token、OTP 种子和私钥不出现在命令行、公开套接字、事件日志、调试快照、异常、测试报告或明文临时文件。限制内存副本，清理可控缓冲区并及时释放会话。不要承诺运行时可以抹除所有第三方库或 JS 副本。

## 4. 条目、回收站和历史

- [ ] **增改**　支持标题、用户名、密码、多个关联 URL、分组、标签、过期时间、自定义字段及保护标记。保留未触及的字段。受保护值只能从私密输入、内部生成、受控连接器或明确允许的原生引用获得。
- [ ] **搜索和使用**　默认排除回收站及禁搜组，保持公开元数据范围。对已过期、无效、未确认、重复 UUID 或跨库引用返回明确结果，不能悄悄改用其他账号。
- [ ] **移动和回收**　复用 `setGroup`、`setParent` 和 `previousParentGroupUuid`。仅在回收站已启用且对象位于外部时调用 [recycleEntry / recycleGroup](https://github.com/keepassxreboot/keepassxc/blob/2.7.12/src/core/Database.cpp#L997-L1020)。关闭回收站时上游可直接删除，KDA 必须在调用前拒绝。禁止父子循环、回收根组或在回收站内二次删除。
- [ ] **恢复**　原组存在且可写时恢复原位，否则选择明确目标组。恢复旧版本前先保留当前版本，保护账号标识、敏感属性和附件。恢复本地历史不会修改网站的实际密码。
- [ ] **人工动作**　永久删除、清空回收站、显式删除或清空历史、改主密码必须由人执行。区分正常历史保留策略与显式清理操作。使用历史关闭或容量很小的库验证恢复设计。
- [ ] **TOTP**　复用 `Totp::parseSettings`、`checkValidSettings`、`writeSettings`、`generateTotp` 与 `Entry::setTotp`。录入外部站点签发的种子时保留算法、位数、周期和编码。验证后再替换旧种子。只在已绑定的任务中按需填写，禁止将种子、二维码内容或验证码返回给 Agent。
- [ ] **健康检查**　强度、重复、过期检查只返回风险类别、数量、条目 ID。内部比对结果不持久化为可复用的密码指纹。备份恢复前先在隔离副本中验证，禁止自动覆盖原件。

## 5. 注册和网站改密的恢复协议

网站与本地 KDBX 无法做一次共同的原子提交。采用先保存可恢复凭据、再提交网页、最后确认版本的顺序。以下是拟议状态名，尚未并入协议。

| 操作状态 | 注册 | 修改网站密码 | 恢复规则 |
|---|---|---|---|
| `prepared` | 先检查重复账户。生成并加密保存待确认的新条目，或绑定指定的现有条目 | 保留当前有效密码，另存加密候选值及原版本 | 回读成功才可填写。失败则停止。候选值不得进入普通登录或搜索结果 |
| `submitting` | 绑定本次账号、目的来源和目标文档，记录即将发送 | 区分当前、新、确认三个字段，新与确认共用同一候选值 | 在可能对网站产生影响前持久化。此后进程退出、回包丢失或超时一律按结果未知处理 |
| `pending` | 等待邮箱、验证码或业务结果 | 新旧值都保留，等待网站结果 | 用操作 ID 续办或查询。禁止自动重复注册、反复尝试新旧密码或仅凭网页跳转判成功 |
| `confirmed` | 新条目标为可用，已有条目不重复创建 | 原密码保留在受保护历史，新密码成为当前值 | 复核目标条目版本后幂等提交。网站成功但本地写失败时恢复同一候选值，重试本地保存，不重提网站 |
| `rejected` | 明确失败的候选条目保留在可恢复区域，现有条目不变 | 当前密码不变，候选版本隔离 | 失败与未知严格区分。已提交但无法确认的操作不得走明确失败分支 |
| `conflict` | 有重复账号或目标被外部修改 | 当前版本不再匹配或出现另一个待确认操作 | 阻止覆盖，保留双方版本供核对。未结操作不能被普通删除或历史清理破坏 |

**数据约束**　拟将候选凭据及操作记录保存在同一加密 KDBX 的受保护字段或专用待确认条目中，绑定库、条目、操作、目标来源和修订。具体表示需通过 KeePassXC 往返测试，不能用普通备注、明文旁路文件或浏览器存储。恢复记录在重启后可用。持久化业务状态和条目变更必须在同一次本地提交完成。确认结果不接受修改目标、注入新秘密或切换版本。

## 6. 非网站秘密

| 类型 | 来源与用途 | 完成条件 |
|---|---|---|
| API Key、Token | 私密录入或授权服务签发，复用 Linux 连接器的受控调用模式 | 绑定目标服务与操作，拒绝凭据被重定向到其他目标。过滤请求头、原始异常、返回体回显。轮换时先验证新版本，再停用旧版本 |
| 数据库密码 | 私密录入、内部生成或由对应业务系统签发，交给受控数据库驱动 | 只在目标连接内部使用。避免将含密连接串交给 Agent。连接失败、轮换中断、权限不足不会丢失旧值 |
| SSH 凭据 | 引用库内受保护的密码或密钥，按目标和任务限定使用 | 校验目标主机身份。限制签名或连接会话的生命周期。结束后释放本次临时身份，不暴露私钥及通用 agent 套接字 |
| 现有连接器 | 对照 [connector_store.py](../kdbx_ai/connector_store.py)、[seo_access.py](../kdbx_ai/seo_access.py) 与原生 `connectorConfig` | 将现有仅限内部读取的配置与网站条目分离。新旧写入方不能并发覆盖。macOS 与 Linux 分别验收，不把 Linux 已有实现当作 macOS 已支持 |

## 7. 平台隔离与稳定性

- [ ] **平台边界**　Core 只依赖凭据读取、保存和会话失效接口。文件型 Keychain、SecItem、ACL、签名绑定和无交互错误映射集中在 [MacGrantStore.cpp](../keepassxc/MacGrantStore.cpp) 与 [MacKeychain.cpp](../keepassxc/MacKeychain.cpp)。[MacVaultEvents.mm](../keepassxc/MacVaultEvents.mm) 负责事件。继续自主签名，Linux 继续使用独立凭据来源。
- [ ] **释放**　只关闭显示器时保留无人值守任务。锁屏、用户会话切换、整机睡眠和空闲超时在安全边界释放。下一请求按需打开。钥匙串实际锁定时释放缓存、返回错误、不弹窗、不循环重试。区分锁屏与钥匙串锁定。核对状态轮询不会延长空闲期限。
- [ ] **真实 Keychain**　沿用 GitHub 托管 macOS 和临时钥匙串。按场景独立记录重复开库、同签名重复授权、不同签名隔离、密码轮换、受控终止测试子进程、并发读写、锁定后恢复。保留现有签名延续测试。不得终止系统服务或使用个人钥匙串。
- [ ] **服务健康**　每个场景前后记录目标 `securityd` 的 PID、启动时间、系统版本和新增崩溃报告。检测重启、崩溃、超时、意外授权请求或数据损坏时中止该场景并保留去敏证据。观测能力不足要标记未验证。对照空载与只读场景，检测到异常不直接断言因果。
- [ ] **适用范围**　[Keychain continuity](../.github/workflows/keychain.yml) 验证跨版本授权，[Cloud release](../.github/workflows/cloud-release.yml) 现有独立钥匙串测试验证轮换和访问。上述稳定性矩阵是新增工作。Runner 系统版本与事故机器不同，不能据此排除特定系统版本的问题。锁屏和真实睡眠需具备相应能力的独立环境。

## 8. 验收与维护

| 验收组 | 上游参考测试 | KDA 额外验收 |
|---|---|---|
| 库与密钥 | TestDatabase、TestKeys、TestKdbx3、TestKdbx4、TestCryptoHash | 异常断电模拟、权限变化、原子替换失败、备份可恢复、两个程序往返无损 |
| 条目与历史 | TestEntry、TestGroup、TestEntrySearcher、TestMerge | 禁搜组、重复 UUID、关闭回收站、历史限额、恢复原组缺失、跨库冲突、未知字段保留 |
| 生成与 OTP | TestPasswordGenerator、TestPassphraseGenerator、TestPasswordHealth、TestTotp | 不可能策略、时钟边界、同一候选复用、历史保护、外部签发值不被错误替换 |
| 任务与连接器 | TestBrowser、TestOpenSSHKey、TestSSHAgent | 在每个业务状态终止临时任务后重启恢复，重复确认与并发更改，检查公开输出及落盘内容 |
| 平台回归 | KDA 的 vault_collection、test_vault、test_password、test_connector_store、smoke_keychain_macos、continuity_macos | 模拟测试与真实钥匙串测试分开。校验测试宏不会进入正式版本，核对 macOS 私有登录回复中的 `origin` 与测试断言，禁止公开回复多出秘密 |

- [ ] 将上游源码、KDA 适配层和回归测试分开维护。按版本和摘要获取原始源码，新增组件显式列入 CMake。升级时检查源文件增删、依赖、编译选项、许可证、默认值及数据模型变化。
- [ ] 对照上游新增的写入、搜索和输出行为做差异审查。每项差异保留测试和理由。未实现、未验证、明确排除及待定项分别记录，禁止以编译或单次通过代替完整覆盖。
