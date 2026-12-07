# 农田网关网络策略发布台

本项目为分布在灌溉站点的网关审定和分发通信规则。中心在发布前检查网络分区、禁止边界、必要服务和节点规则容量。网关只接受发给自己的已签策略包，再凭独立激活凭证实际切换。中心依据签名回执和到期观察解释已确认的安装状态；网关在本地隔离、无策略或策略到期时拒绝所提交的流量。

当前版本只对操作员提交的合成或已收集的 IPv4 流量元组作判定和记录。系统不接入生产控制设备，不探测远端，也不写入操作系统的防火墙。外部运维负责传递策略包和回执，并保护账本及密钥文件。中心显示已核验的安装证据；网关临时隔离和本地到期的实时行为须从网关查询。

## 环境及试用

使用 Node.js 22.23.4、内置 SQLite 和密码模块，无外部 npm 依赖。

    npm test
    npm run build
    npm run demo
    node bin/fieldnet.js --help

演示创建中心和两台网关的临时独立账本。保护规则先拒绝一份不安全草稿；合法草稿经运行和安全两类签名审批后分发。准备时仍使用旧策略或默认拒绝，正式激活后才能通过获准服务。演示也会在网关重启后验证签名证据、隔离和到期拒绝。

`rollout/center.js` 导出 Controller；`gateway/receiver.js` 导出 Edge；构造参数为数据库路径、配置、密钥对及可选的毫秒时钟。退出前调用 close。配置变更属于重新配置，不可以用其它公钥、地址清单或节点预算打开同一数据库。

命令行通过 keygen 创建 0600 密钥文件并在标准输出给出公钥，默认不覆盖。sign-vote 使用审批者的私钥文件。center 或 edge 操作分别指定数据库、配置、私钥路径，随后是操作和 JSON 输入文件，可用短横线读标准输入。配置、数据库及密钥各自独立；Linux/macOS 下数据库目录和私钥文件须仅本用户可访问。宿主调用库时负责验证调用身份、保护数据库目录与各角色密钥并独立核对待加载的公钥。

## 配置与草稿

中心配置包含 cluster、inventory 和 reviewers。inventory 字段如下。

| 字段 | 契约 |
|---|---|
| zones | 2 至 80 项，各含 id 与 cidr。IPv4 CIDR 相互不重叠，使用规范网段地址和 1 至 32 位前缀。 |
| nodes | 每项含 id、zone、key 与 budget，须引用登记分区。网关各有独立 Ed25519 公钥，budget 是节点最多接受的规则行数。 |
| guards | 每项含 id、from、to、protocol、ports。不同分区之间任何与保护范围重叠的允许规则都阻断发布。 |
| probes | 每项含 id、from、to、protocol、port、expect，作为检查策略的必要服务或必要拒绝。至少一条，expect 为 allow 或 deny。 |

reviewers 含 id、role、key。role 是 operations 或 security，两类须使用不同公钥，公钥以 Ed25519 DER SPKI 规范 Base64 表示。网关配置含 node、zone、controller（中心公钥）和 budget 这四项。普通标识从小写字母开始，最多 48 个小写字母、数字和连字符。所有时刻为整数 Unix 毫秒。

propose 接收 description、ttlMs 和 rules。ttlMs 为 1000 毫秒到七天。规则包含 id、from、to、protocol（tcp 或 udp）、ports（含起止的 start 和 end）、effect 及 reason。前端可查规范草稿摘要、保护范围冲突、探针不符、容量阻断以及与最近可比较草稿的规则差异。只有涉及本网关分区的规则才下发到该网关。同一端口和路径的拒绝优先；没有允许的流量默认拒绝。impacts 以 draft 摘要查询每个网关已确认而未过期策略到草稿的有效端口差异，用已确认版本推算，无法替代节点最新隔离检查。

审批者用 sign-vote 对包含 draft、reviewer、decision、note、time 的正文签名。decision 为 approve 或 reject，中心用 vote 收录签名报文。需要运行和安全各至少一项批准，已有明确拒绝时须修订草稿重新提交。重复同一审批不覆盖原记录。review-state 按 draft 查询各角色审批及草稿阻断情况。

## 发布、到期与恢复

- begin 按 draft 开启一次发布。每个网关的策略包包含发布序号、原安装版本、目标节点、有效期和编译内容。package 按 release、node 取得签名包。
- 网关 prepare 核验目标、公钥签名、时间、分区、容量及单调序号，写入准备状态并返回签名回执。完成准备仍不会改变活动策略。把回执交给中心 receipt。
- 中心待所有目标已准备后通过 authorize 按 release 输出独立激活凭证。操作员将凭证分别交给网关 activate，再登记各激活回执。全部确认后发布完结。发布在准备时可 cancel（release、reason）；发出激活凭证后不能本地取消。多个网关的实际切换可能有时间差。
- 现场用 isolation 设置或清除独立隔离（isolated、reason）。隔离期间网关拒绝策略激活与数据流，已安装版本保留。解除后若策略仍在有效期，可继续按原规则判定流量。
- 已发激活凭证的发布若超过有效期还未结，须等未确认目标提供 expiry（release）签名观察，由中心 reconcile 逐一核验。它说明该节点实际安装的是哪版，不把未确认目标假设为未安装。收到有效的迟到激活回执时可填补旧记录，不能让后续已确认的节点版本倒退。
- 版本未活动、策略过期、目标分区不相干或隔离时，observe 根据 source、destination、protocol、port 判定返回可解释结果并写入本地账本。observe-batch 可原子办理最多 200 个元组，任一输入不合法整批撤回。observations 支持 after、limit、version、effect；counts 支持 version、start、end，结束时刻不包含在范围内。
- 中心 status（release）查发布目标，history 查版本历史，progress 给出各节点已确认版本、待确认阶段及到期恢复所需证据，evidence（node）可读签名材料。verify 对照签名、草稿、安装证据与审计一致性；网关 verify 核对准备、激活及本地审计。审计摘要用于核对损坏与状态关联，仍需信任本地运行环境与受保护备份。

SQLite 使用外键、WAL 和完整同步提交。业务变更和审计摘要同事务写入，回退的本地办理时钟会使写入失败。中心和每台网关分开保存数据库；重开数据库时需同一配置和身份。防火墙真实部署、系统级流量采集和密钥流转由调用方承担。
