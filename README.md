# 环境声明的选择性披露与验收回执编译

数值是离散的合成材料份额。protected 的可辨认性按本例明示的事实集合判断。陈述包只包含范围、来源凭据及批次关联，第三方签记使用 Node.js 本地可验证机制，无需外部身份服务。 offers 提供该批可用的签名断言名称；撤回只影响当前采信，不等于接收人忘记持有过的内容。

资料目录 inputs 包含 policy.json、case.json。资料入口只检查文件和 JSON 外层格式。

## 本地运行

使用 Node.js 22 和 npm 安装锁定环境、检查资料并运行测试。

```sh
npm ci --ignore-scripts --no-audit --no-fund
node inspect-inputs.mjs
npm test
```

可向检查入口传入另一个资料目录。输出包含相对文件名及字节数，错误会附上文件名。
