# 单向站内消息

WZWX、MCPHub 和 OA 可以在各自数据库、账号和权限体系内使用同一个收件箱协议。库不创建表、不访问外部服务，也不跨系统分发消息。消息正文为纯文本。

## 接入 PostgreSQL

1. 在应用自己的 schema 安装 `schema.sql`，由应用迁移管理版本。提供只读关系 `jx_message_identity(uin bigint, issuer text, subject text, created_at timestamptz)`，只返回可接收消息的有效用户。UIN 在本库全局唯一且不可复用，签发方与主体组合也须唯一。租户间账号会重号的服务要先映射到独立平台 ID，按租户隔离 schema 或库。
2. 写入不可变的模板版本。手动模板的 event 留空值 NULL，内部事件模板用唯一的事件名。标题与正文支持 `{{name}}` 纯文本变量。普通模板的接收范围、后续注册用户可见性和有效小时数支持发布时覆盖，零小时为永久。
3. 由宿主认证会话，构造 `Principal` 并显式校验管理权限后赋予 CanPublish。绝不能从请求体反序列化 Principal 或 Event。将带请求上下文的 GORM 数据库传给 Publish、List、Read，数据库错误由服务端映射为安全响应。标识使用十进制字符串，支持服务自己的字符串类型。
4. 通知回复时由业务事务调用 Notify。Key 为发布者范围内唯一、稳定的 16 至 64 位字母数字、连字符或下划线组成的键，Reference 为可对接收者展示的业务引用。找不到有效账号时返回空回执。不要传私密正文、凭证或未经校验的 URL。仅在原业务记录的所有权验证通过后才允许读取详情。

定向消息在事务内批量写入收件人，全体公告首次阅读时写入回执。未读数和列表均按有效期、账号可见范围及已读记录查询。筛选后按可见时间和消息 ID 进行游标翻页。单个请求的大小由宿主限制。

## Web 接入

`web/` 提供 React 19 源码，随 Go 模块一起版本化。运行 `go mod vendor` 后将前端别名 `@jx-message` 指向 `vendor/github.com/JUXON-AI/jxpkg/message/web`，同时把该目录加入 Tailwind 4 的 `@source` 和前端容器构建上下文。独立 Web 项目也可固定相同版本取得该目录。使用宿主已有的 BoardUI 主题与源码别名 `@/components`、`@/utils`，依赖 React Query 5、Remix Icon 4 及 BoardUI 的按钮、头像、Chip、弹窗、Tabs、Skeleton、表单、Popover 和 template-copy。

- 在 QueryClientProvider 下提供 `client.ts` 的 MessageProvider，按 MessageClient 接口注入查询、已读、发布请求、缓存键、日期、变量名称和页面跳转。缓存键应隔离当前服务、用户及租户，切换用户时重置组件状态。
- 导航栏调用 `useMessages(uin, "unread")`，将同一计数传给 MessagePreview 和 Inbox。铃铛展开时才查未读列表，显示最近三条。详情 action 由宿主根据允许的事件类型映射到受保护的页面或对话框。
- 管理端可挂载 MessageComposer 和 SentMessages。UI 权限判断不能代替后端鉴权。

## 验证

`go test -race ./message` 运行输入、权限和渲染测试。将 JX_MESSAGE_TEST_DSN 指向一次性回环 PostgreSQL 的空白 *_test 数据库后，还会在回滚事务里验证群发、幂等、定向事件和跨用户隔离。Web 由接入服务在实际 BoardUI 主题和接口环境中验证。
