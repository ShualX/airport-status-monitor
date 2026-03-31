# Airport Status Monitor

一个适合部署在群晖 NAS 上的机场节点状态页，支持握手检测和基于 `sing-box` 的真链接延迟测试。

## 已实现

- 每 `60` 秒自动巡检一次节点
- 页面展示节点三种核心状态：
  - 在线
  - 握手可达但真链接失败
  - 离线
- 展示每个节点过去 `1h / 24h / 7d / 1m` 的可用率和历史图
- 支持前端编辑并保存：
  - 订阅链接
  - 超时
  - 检测周期
  - 并发
  - 过滤规则
  - 测速目标
  - 真链接延迟测试开关
- 支持搜索、筛选、排序、选中节点单独测试
- 支持多订阅输入
- 支持自定义垃圾节点过滤规则，支持普通关键词和 `regex:` 正则
- 支持协议解析：`vmess`、`vless`、`trojan`、`ss`、`ssr`、`hysteria2`、`hysteria`
- Docker 镜像内置 `sing-box`

## 检测方式说明

### 1. 握手检测模式

- `vmess`、`vless`、`ss`、`ssr` 默认做 `TCP connect`
- `trojan` 或声明了 `tls` 的节点做 `TLS handshake`
- `hy2` / `hysteria` 因为走 `UDP/QUIC`，当前版本不会做真实握手回退检测

### 2. 真链接延迟测试模式

开启后，后端会：

1. 为节点动态生成临时 `sing-box` 配置
2. 启动本地 `mixed` 代理入口
3. 通过该节点代理访问所选测速目标
4. 用目标请求结果作为延迟和可用性判断依据

当前真测速已接入的协议：

- `vmess`
- `vless`
- `trojan`
- `ss`

当前策略：

- 真链接成功：记为 `在线`
- 真链接失败但握手可达：记为 `握手可达但真链接失败`
- 真链接失败且握手也失败：记为 `离线`

## 本地启动

```powershell
node server.js
```

打开：

- 本机: [http://127.0.0.1:3000](http://127.0.0.1:3000)
- 群晖: [http://192.168.3.35:3000](http://192.168.3.35:3000)

## 群晖 Docker 部署

```bash
docker-compose build --no-cache
docker-compose up -d
```

然后访问：

- [http://192.168.3.35:3000](http://192.168.3.35:3000)

## 配置说明

`config.example.json` 示例：

```json
{
  "listenHost": "0.0.0.0",
  "listenPort": 3000,
  "refreshIntervalSeconds": 60,
  "timeoutMs": 5000,
  "concurrency": 10,
  "probeTarget": "gstatic",
  "realLinkTestEnabled": false,
  "singboxBinary": "sing-box",
  "subscriptionUrl": "https://example.com/your-subscription",
  "manualLinks": [],
  "filterRules": [
    "过期时间",
    "剩余流量",
    "网站地址",
    "官网",
    "客服"
  ]
}
```

说明：

- 实际使用时请复制 `config.example.json` 为 `config.json`
- 不要把 `config.json` 提交到公开仓库
- 历史检测会保存到 `data/history.json`

## 文件说明

- `server.js`: 后端接口、定时巡检、历史聚合、真测速执行逻辑
- `public/index.html`: 监控面板和前端配置编辑
- `config.example.json`: 示例配置
- `docker-compose.yml`: 群晖容器部署
- `Dockerfile`: 镜像构建文件
- `data/history.json`: 持久化保存检测历史
