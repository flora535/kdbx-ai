# KDA 浏览器账号生命周期复用清单

[本轮迭代事项](keepassxc-iteration.md) · [CLI 范围与权限](keepassxc-cli-reuse.md) · [Core 写入与恢复](keepassxc-core-reuse.md)

对照基线为 本轮迭代前的 KDA 版本、[KeePassXC-Browser 1.10.4.1](https://github.com/keepassxreboot/keepassxc-browser/tree/8b0b2c4347126f4983f59ea7dd6ca2a2a667cf48/keepassxc-browser) 和 [KeePassXC 2.7.12](https://github.com/keepassxreboot/keepassxc/blob/2.7.12/src/browser/BrowserService.cpp)。清单覆盖 macOS Chrome 的登录、账号创建、网站改密、OTP、凭据保存与恢复、浏览器交接。下列复选框代表待验收项，已有部分实现也要通过同一组验收。

## 1. 业务操作与浏览器交接

| 任务 | 办理前 | 扩展与原生进程各自负责什么 |
|---|---|---|
| 现有账号登录 | Agent 打开登录页，选定标签页、库和条目 | 扩展识别用户名、密码和 OTP。原生进程仅按需提供现有值，不创建新版本 |
| 现有凭据注册 | 选定已有条目并打开注册页 | 用同一密码填写新密码与确认框。不得自动改写或复制已有条目 |
| 生成凭据并注册 | 指定目标库、账号资料及目标标签页。原生进程绑定本次来源，检查重复账户 | 扩展只报告必要约束，Core 生成密码并加密保存待确认条目。写入验证通过才能填写。业务确认后自动启用条目 |
| 网站改密 | 指定当前条目与改密任务 | 扩展分别识别当前、新、确认密码。Core 加密保留新旧版本，确认成功后更新当前值及历史。与修改 KDBX 主密码的 `kda passwd` 分开 |
| 验证与续办 | 提供同一操作 ID，重新绑定待处理页面 | 使用已保存的候选值。重复命令不重新生成密码、不再次注册。结果未知时保留恢复入口 |

当前 `kda login`、`kda register` 使用已有条目。新建注册、网站改密及操作恢复是计划功能。非网站秘密走连接器，不能通过网页表单或扩展接口任意提取。

1. Agent 先打开目标页，提供 Chrome 标签页 ID、库 ID 和必要的条目 ID 或新账号资料。不传选择器、秘密、登录步骤或预设成功页面。
2. 交接后先验证 Codex 扩展已停用。独立模式发现 Codex 启用就停止。从探测、填入到清理完成，Agent 不参与浏览器操作。其他观察者的进一步隔离仍待单独处理。
3. 扩展只在目标文档识别字段和约束。原生进程负责条目选择校验、生成、保存、版本与幂等控制。浏览器不负责保管候选值或恢复记录。
4. **浏览器状态**　独立模式的 `submitted` 仅表明已提交。Codex 模式的 `agent_ready` 仅表明文档、残留与历史检查通过。只在未填写过凭据且验证页为空时返回 `verification_required`。已填过凭据后需要人工验证时，继续保护私有页面，不能按公开空白页交回。
5. **业务状态**　Agent 在安全交接后判断网站结果，通过操作 ID 确认成功、明确失败或保留待核对状态。登记结果的请求不得附带密码、切换账号或修改来源。按 [Core 恢复协议](keepassxc-core-reuse.md#5-注册和网站改密的恢复协议) 更新加密记录，禁止将页面跳转或交接成功视为网站已接受新密码。

## 2. 拿来用

下面的路径相对于上游 `keepassxc-browser/`。先锁定源文件，再提取表中逻辑。保存原始文件、来源提交、文件摘要、许可及本地差异。每条规则只保留一份实现，移除对应的 KDA 手写分支。

| 编号 | 上游来源 | 保留的内容 | 替换或补齐的位置 |
|---|---|---|---|
| A1 | [common/sites.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/common/sites.js) | 两张预置站点表，以及输入框、字段组合、Shadow DOM、OTP、分段 OTP、长度、提交按钮、遮挡例外 | 当前没有这组规则。仅用于页面识别，不能扩大可接收凭据的域名范围 |
| A2 | [common/global.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/common/global.js#L154) 和 [content/keepassxc-browser.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/content/keepassxc-browser.js#L822) | `siteMatch`、`matchWithRegex`、URL 规范化依赖、`usePredefinedSites` | 选择用户名单页及增强识别规则。站点偏好中的通配符仅对这些规则生效 |
| A3 | [content/fields.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/content/fields.js#L389) 和 [content/ui.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/content/ui.js) | 搜索过滤、可见性、父元素、遮挡、顶层元素检查和尺寸阈值 | 替换 `keepassxc-form.mjs` 中的 `visible` 和重复筛选规则。将属性读取改为局部函数 |
| A4 | [content/totp-field.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/content/totp-field.js#L43) 和 [content/fields.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/content/fields.js#L124) | `autoCompleteIsOneTimeCode`、`isAcceptedTOTPField`、`isValid`、分段输入识别及例外 | 替换 `isOtp` 和固定 6 至 8 格的推断。只在实际验证码长度与格数匹配时填写 |
| A5 | [content/form.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/content/form.js#L43) 及 `content/keepassxc-browser.js` | `getForm`、`getFormActionUrl`、`getCredentialFieldsFromForm`、`getFormSubmitButton` 的查找顺序与网站例外 | 替换只接受一个标准 submit 控件的逻辑，把候选按钮交给 KDA 复核 |
| A6 | [content/fields.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/content/fields.js#L283) | 字段标识、属性与 XPath 定位、CSS 转义和位置重查 | 替换只能按 id、name 定位的手工映射。无需迁移旧选择器格式 |

## 3. 适配后用

| 编号 | 上游入口及当前缺口 | KDA 的实现要求 |
|---|---|---|
| B1 | `fields.js` 的 `getAllPageInputs`、`getAllCombinations`、`getCombinationFromAllInputs` 和 `keepassxc-browser.js` 的 `createCombination`、`identifyFormInputs`、`initCombinations` | 以文档为单位收集候选，覆盖独立输入框、外部关联按钮、单页与分步表单。替换 `document.forms` 单一路径。多个候选无法唯一确定时停止，禁止逐个尝试凭据 |
| B2 | [observer-helper.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/content/observer-helper.js) 的 `initObserver`、`getInputs`、`findInputsFromShadowDOM` 和增删、过渡事件处理 | 在接管期间观察动态插入、隐藏、替换和 SPA 切换。保留遍历限额，合并重复事件。支持可访问的开放 Shadow DOM。导航、取消、断线和完成时断开观察器。不能因 DOM 更新主动取密 |
| B3 | 上游 manifest 的多框架处理与 `keepassxc-browser.js` 的 iframe 策略 | 将 `extension.js` 中固定的主框架探测扩展到选定标签页内可验证的同源 frame。锁定 tab、frame、document 和来源，探测后文档变化即废弃。跨源、来源不明或不可访问的 frame 停止，不向全部 frame 广播凭据 |
| B4 | [fill.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/content/fill.js#L349) 的 `setValue`、`setValueWithChange`、`setTOTPValue`、`fillSegmentedTotp` | 复用焦点、异步渲染和输入事件顺序。保留 KDA 原生 setter 与写前写后复核。禁止把密码或验证码复制到键盘事件的 key、输入事件的 data、页面消息和日志。密码只进密码框 |
| B5 | `form.js` 的自定义提交控件、`fill.js` 的 `performAutoSubmit` | 保留每一步只提交一次。原生表单检查最终 POST 地址、按钮覆盖属性及目标窗口。JS 表单需避免默认 GET。无 form 的自定义按钮只在归属明确且不触发危险默认行为时点击。目标变化、提交失败或等待超时不得盲目重发 |
| B6 | [custom-fields-banner.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/content/custom-fields-banner.js) 和 `fields.js` 的 `useCustomLoginFields` | 支持用户指定用户名、当前密码、新密码、确认密码、OTP、提交按钮以及清除映射。只持久化定位信息，按来源与路径隔离，不保存值和 URL 参数。网页改版导致映射失效时重新识别，不要求重新授权密码库。不得让 Agent 在填写期间选择控件 |
| B7 | `keepassxc-browser.js` 的 `passwordFilledWithExceptions` 与 `sites.js` 的特殊页面处理 | 只保留识别提示。KDA 在原生端维护本次选择的条目和已发字段。登录、注册、改密按显式任务区分。新密码与确认密码只取一次。页面例外不能触发重新取密、换账号、从登录升级为改密或要求填写另一个独立秘密 |
| B8 | [桌面端 BrowserService.cpp](https://github.com/keepassxreboot/keepassxc/blob/2.7.12/src/browser/BrowserService.cpp#L1549) 的 `handleURL`、`handleURLWithWildcards`、`sortPriority` | 单独对照上游 URL、表单 URL、路径和通配符匹配用例。候选匹配与排序可以借用。已选条目的凭据接收方继续由 KDA 按协议、主机和端口复核，禁止自动换条目。给出与上游不同的预期结果 |

### 新增的生成、保存、更新和恢复任务

| 编号 | 上游来源 | 复用逻辑及 KDA 的差异 |
|---|---|---|
| B9 | [content/pwgen.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/content/pwgen.js) 的 `generate`、`fill` | 复用调用原生生成器和字段长度检查的思路。约束先送 Core 校验，不截断已生成密码，不因网页提示擅自降低强度。注册、改密及其确认框共用本次候选值 |
| B10 | [content/form.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/content/form.js#L116) 的 `getNewPassword`、`getUsernameValue`、`onSubmit` | 复用字段顺序和确认框判定。综合 autocomplete、字段归属、已有账号和业务操作识别角色。填入前确认映射，不靠事后抓取任意表单密码来保存。两个密码框可能是注册确认，也可能是当前密码和新密码 |
| B11 | [content/keepassxc-browser.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/content/keepassxc-browser.js#L541) 的 `rememberCredentials` 和 [content/banner.js](https://github.com/keepassxreboot/keepassxc-browser/blob/1.10.4.1/keepassxc-browser/content/banner.js) 的 `saveNewCredentials`、`updateCredentials`、`verifyResult` | 复用新增、相同、更新与冲突的决策。比较及落盘在 Core 内完成。仅处理显式任务，同名不能覆盖，不拉取整库到浏览器。去掉保存横幅与任意页面提交监听 |
| B12 | KDA 的 `runLogin`、`sealHandoff`、`MacBroker.cpp`、`ChildSession.cpp` 与新增的恢复流程 | 绑定操作 ID、库、条目、来源、修订和文档。当前密码仅用于改密的当前密码框，候选值仅用于新密码和确认框。扩展断线、进程崩溃、网页已提交却未回包时从加密记录恢复。交接清理需同时核对旧值、新值和 OTP 等已填秘密，不能只检查一个密码 |

## 4. 不引入

| 不引入的功能或代码 | 继续由谁处理 |
|---|---|
| 上游后台服务、数据库联接、解锁、全量凭据列表、自动选账号和页面加载自动填入 | KDA 原生进程、配对协议及显式 CLI 请求。保留 `vault_id`、`entry_id` 和 `tab_id` 校验 |
| 任意页面密码采集、整库凭据缓存、任意密文字段提取、Passkey、HTTP Auth、系统级 Auto-Type、剪贴板 | 显式任务的密码生成、保存与版本更新由原生 Core 处理。非网站凭据由连接器消费 |
| 全量弹窗、图标、自动补全、通知、密码保存横幅、更新检查、数据库状态界面 | 复用字段选择所需的最小交互，保留 CLI 固定结果与错误码 |
| 全站常驻脚本、整份上游权限清单、全局修改 DOM 原型、强制打开封闭 Shadow DOM、未经复核直接调用 `form.submit()` | 只在任务期间按需注入。无法确认接收方时停止。保留 KDA 的隐私清理、历史清理、断线恢复及 Codex 交接 |
| 旧版站点 JSON、逐站步骤、成功 URL、成功选择器、逐站审批、调用程序白名单 | 内置网站规则随上游版本更新。Agent 在交接后判断业务结果 |

## 5. 代码落点与替换顺序

| 顺序 | 改动位置 | 完成条件 |
|---|---|---|
| 1 | 上游源码、提取脚本、`src/chrome.rs`、`kdbx_ai/setup_chrome.py` | 从锁定版本生成单一页面脚本，提取符号缺失或依赖变化时构建失败。只打包需要的代码。两个扩展生成入口加载同一份脚本，不维护两套逻辑 |
| 2 | `kdbx_ai/keepassxc-form.mjs` | 用 A1–A6、B1、B2、B4、B5、B9、B10 替换手写识别和填写。保留 KDA 的接收方复核和有副作用的提交决策。页面脚本在 Chrome 隔离环境运行。注入函数不能依赖未随它注入的模块变量 |
| 3 | `kdbx_ai/extension.js`、`kdbx_ai/chrome-login.mjs` | 落实 B3、B6、B8、B11。由扩展选定唯一文档，保存手工字段映射，管理每次任务的观察器。删除重复轮询和旧识别分支。不得向其他文档注入凭据 |
| 4 | `keepassxc/MacBroker.cpp`、`keepassxc/ChildSession.cpp`、`kdbx_ai/chrome-guard.mjs` | 落实 B7、B8、B12。当前协议最多三次字段请求，且只能发一次密码。新增按操作和字段角色约束的协议，版本不匹配时拒绝取密。严禁只放宽次数上限。页面探测和 DOM 重绘不应消耗请求次数。页面例外不能重置原生端的已发字段记录。保留接管、清理和恢复流程 |
| 5 | 下列测试文件及 `.github/workflows/` 的相关任务 | 每个编号至少对应一个正例和一个失败或边界用例。两套打包入口、扩展重载与真实 Chrome 原生桥接都要验证 |

## 6. 实施与验收

CLI 与 Core 先确定操作协议及加密保存流程，再接通有写入能力的浏览器任务。按顺序完成以下工作。测试使用合成账户。每个用例都要核对取密次数、提交次数、接收文档、对外返回值和清理结果。

- [ ] **来源与打包**　锁定上述提交及源文件摘要。为 A1–A6、B1–B12 记录上游符号、依赖、KDA 落点和测试名。原始文件与适配代码分开，保留 GPL 声明。Rust `src/chrome.rs` 和 Python `kdbx_ai/setup_chrome.py` 打包同一组浏览器资源，摘要覆盖所有运行时依赖。离线加载成功，不在运行时下载脚本。
- [ ] **识别**　扩展 `tests/smoke_form.py`。覆盖同页、用户名先行、独立密码页、注册确认密码、搜索框、多个候选、遮挡、隐藏、动态替换、无 form、按钮在 form 外和开放 Shadow DOM。拒绝用例不得写入任何凭据。
- [ ] **站点规则**　按 A1 的每个条件分支制作合成 DOM，使用拦截请求的固定 URL。至少覆盖 Google 按钮、AWS 登录、GitHub 遮挡、Reddit Shadow DOM、Steam 分段验证码及 Amazon OTP 长度。每类加一个相似域名或错误页面的反例。无需访问真实网站。
- [ ] **填写与提交**　覆盖受控输入、延迟启用按钮、独立 OTP、同页 OTP、分段与长度不符、自定义提交控件、手工映射失效和重置。验证字段事件、异常、存储与返回消息不携带额外明文。验证同一步不会重复取密或提交。
- [ ] **文档与来源**　扩展 `tests/chrome-login.test.mjs` 和托管 Chrome 测试。覆盖同源 iframe、跨源拒绝、frame 替换、探测后跳转、表单地址变化、端口变化、近似域名、跨站重定向、GET 和新窗口拒绝。验证错误文档收到零凭据。
- [ ] **交接与恢复**　扩展 `tests/chrome-guard.test.mjs` 和 `tests/smoke_mac_native.py`。从扩展停用到清理完成始终保持交接保护。覆盖空白 CAPTCHA、填写后出现验证码、SPA、提交失败、历史回退、密码残留、超时保留、断线、恢复、取消和标签页关闭。确认观察器及导航监听撤销。
- [ ] **注册与保存**　已有条目注册、新建注册、重复账户、确认框、单页及跨页、密码约束冲突、网站拒绝、邮箱验证、保存失败。加密候选未落盘前零填写，重复请求只有一个条目。检查网页改版不要求逐站重配。
- [ ] **网站改密**　覆盖两框、三框、分步改密、自动填充干扰、错用当前密码、登录页伪装成改密页、密码规则变化、历史容量为零。核对角色不混用、候选值一致、旧版本可恢复。禁止把新密码写入当前密码框。
- [ ] **中断与恢复**　在生成、候选保存、发送、网站接受、确认及本地提交各阶段模拟中断。验证可重启续办、重复确认不重复写入、外部并发修改不被覆盖。独立验证 `submitted`、`agent_ready` 均不能直接触发业务成功。
- [ ] **发布前核对**　GitHub 托管 macOS 上验证真实 Chrome、配对、重载及升级。检查打包产物没有上游后台、自动取密入口或额外权限。删除重复算法和已废弃的站点配置依赖。对每个保留差异给出理由和对应反例，全部通过后才能标记完成。

后续升级先对照锁定版本检查新增、删除和变更的上游规则，再重放相同用例。新增规则要么纳入同步并增加样例，要么明确列入排除项，不能默默跳过。
