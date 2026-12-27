# ThingsPanel DLMS/COSEM 原生只读插件

自有代码采用 Apache-2.0；固定依赖 Circutor gosem v1.3.5 的 MIT 出站编码。Go 直接连接电表 TCP WRAPPER 或透明 TCP HDLC 网关，不需要 Python、桥脚本或额外读表进程。本仓提供独立的源码候选，尚未发行正式二进制/镜像或完成正式平台、实机验收。验证范围见 [VERIFICATION.md](VERIFICATION.md)。

## 兼容范围

- SDK Discover/Collect、服务 ID dlms、表单、绑定和 MQTT 运行层保持原样。
- LN、TCP WRAPPER 或 HDLC-over-TCP、None/Low；APDU 只发 AARQ、GET、RLRQ，HDLC 增加 SNRM/DISC 链路协商。Data class 1 attribute 2；Register class 3 先读 scaler/unit attribute 3 再读数值 attribute 2。
- 表号读成功才发现设备，采集重读表号；remote ID 仍为 `dlms-<Server SAP>-<表号SHA256前16字节hex>`，source_id 继续由运行层隔离。
- GET 允许初始块加最多 256 个续块；累计响应 APDU 不超过 1 MiB。TCP 按声明长度完整收包，校验地址、invoke ID、块号和协商。
- 普通 octet-string 上报 `hex:...`；标量支持有限数字、布尔和 UTF-8 字符串。未缩放整数通过 json.Number 保持 int64/uint64 精度；非零 Register 缩放沿用旧版 float64 算法，极大整数缩放仍可能失精度，不能宣称所有缩放读数都精确。
- 任何点位、表号或倍率读取失败，整次采集失败，不返回部分遥测或用 0 替代。整个调用（含最佳努力释放）受 timeout_ms 和 context 限制。

HDLC 仅支持单字节单播地址 1–126、窗口 1、不分段、协商信息长度最多 128 字节；不支持多字节地址、分段、串口/Mode E、SN、HLS、加密套件、Profile Generic、日期/数组/结构数据点、UDP、主动推送、SET/ACTION 或校时。不是整个 DLMS 标准的完整实现。

## 构建与测试

需要 Go 1.25+；依赖源码与许可已放入 vendor，无需下载运行库即可测试/构建：

```sh
GOWORK=off go test -mod=vendor ./...
GOWORK=off go test -mod=vendor -race ./...
GOWORK=off go vet -mod=vendor ./...
GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=vendor -o dlms-connector .
GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -mod=vendor -o dlms-connector .
```

仓内测试对端自行构造协议数据，既不导入生产编码器也不调用 Python。额外的历史测试/独立外部电表进程互通材料在仓外，由本轮报告记录，不属于此源码或发行清单。

## 使用

配置字段和默认值维持原约定，新增可选 `transport`，默认为 `wrapper`；设为 `hdlc-tcp` 时由用户提供透明 TCP 端口。例见 examples/access-point.json。一个接入点代表一个 Server SAP 下的逻辑电表；所有 OBIS、类别、地址和读权限由设备所有者提供，不扫描网络或枚举设备。

Low 认证使用 `authentication: low` 和 `password_env: DLMS_METER_PASSWORD`，密码由部署方注入对应环境变量。只支持非空、1～64 字节的有效 UTF-8 密码；不支持任意二进制密码。密码不放入 voucher、命令行、日志或遥测。None/Low 只用于所有者授权的受控链路。

不再读取 DLMS_PYTHON 和 DLMS_BRIDGE_PATH；已有变量会被忽略。构建最低 Go 版本从原 1.22 升为 1.25。这是运行依赖与构建工具变化，不改变平台设备字段和身份。

Dockerfile 为单个 Go 二进制的 scratch 配方，复制 CA 证书和许可材料；本轮没有构建/启动容器。examples 中的安装清单只指向本地 candidate 标签和空镜像 ID，不可作为正式安装目录直接发布。

## 许可与出处

见 LICENSE、LICENSE_SCOPE.md、THIRD_PARTY_NOTICES.md、provenance/。MIT/BSD/EDL 依赖保留原许可，不能声称全部第三方也变成 Apache。

本仓从新根提交建立，只导入有授权的自有平台代码及列明的宽松许可依赖，未继承旧 Git 对象。它不是法律意义的盲式 clean-room 声明。旧公开发行物与其许可责任不会因本候选而消失，也未由本轮改动。
