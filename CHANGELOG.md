# Changelog

## 0.1.0 (2026-12-27)


### Features

* add better error handling if the handshale fails with eof error ([#14](https://github.com/schubertcs/https_inspector/issues/14)) ([cd42829](https://github.com/schubertcs/https_inspector/commit/cd428298b3278f4b564a3c3d670b28de927b8edc))
* add MIT license ([9664b45](https://github.com/schubertcs/https_inspector/commit/9664b459f3e9b92ffb39fa972c5210c16dab1b50))
* add protocol version checker ([f4c0191](https://github.com/schubertcs/https_inspector/commit/f4c019151edcbbdc89f7c7727aa5e661c99dc820))
* add readme ([cdcb718](https://github.com/schubertcs/https_inspector/commit/cdcb718ecc522594e1ce3a2c9195fb62b3365862))
* ai driven implementation of wss support ([c8b79b3](https://github.com/schubertcs/https_inspector/commit/c8b79b3de45634eef5b34b3b2b4c895c31e1b30d))
* apply review comments ([b221f13](https://github.com/schubertcs/https_inspector/commit/b221f13fd080195ee1dc5ca8e1fc3ff3f9cd3060))
* extend readme for new wss feature ([e0473f4](https://github.com/schubertcs/https_inspector/commit/e0473f4ccd4cead81224ff11a7fc09b63b84c943))
* inital commit with first checks ([405ce6c](https://github.com/schubertcs/https_inspector/commit/405ce6c4f4a7cdb803f337ba49dd1f69598e0c91))
* introduce release workflow ([#16](https://github.com/schubertcs/https_inspector/issues/16)) ([4e23295](https://github.com/schubertcs/https_inspector/commit/4e232952be48c744d577cb1022af4b4fac728f6a))
* report HTTP redirects instead of following them silently ([ece9985](https://github.com/schubertcs/https_inspector/commit/ece9985fde815b7b02bb3ada5a148f982d3486ef))
* report TLS 1.2 as a note instead of a warning ([0d8a64c](https://github.com/schubertcs/https_inspector/commit/0d8a64c3202b898e31e35bb0d4f2bdd3c19bdab5))
* run TLS protocol and certificate checks for wss:// targets ([e9529f7](https://github.com/schubertcs/https_inspector/commit/e9529f7f93cd7cb56c89281090890ea9acc90a78))
* warn when a wss:// query string is sent over unverified TLS ([8d74bd4](https://github.com/schubertcs/https_inspector/commit/8d74bd4e0303fbac19e52ae0fde8f314386a33ad))


### Bug Fixes

* bound connections by an overall deadline ([#10](https://github.com/schubertcs/https_inspector/issues/10)) ([3784ac5](https://github.com/schubertcs/https_inspector/commit/3784ac526cf2954e0d1c0018d137b85a7723927c))
* check dates only on the verified certificate path ([c4c901a](https://github.com/schubertcs/https_inspector/commit/c4c901a74227e2ccbd93f5d7ff3706f32aa51fbc))
* clarify certificate date messages and avoid duplicates ([e7d695a](https://github.com/schubertcs/https_inspector/commit/e7d695a2989af8d8aef407a5fe781ff0c3d63d28))
* detect legacy-only servers that reject the handshake ([da77b10](https://github.com/schubertcs/https_inspector/commit/da77b10e362ac53aa45f6c3cbfa85a5ae98fd695))
* do not list the leaf certificate twice ([033d7ca](https://github.com/schubertcs/https_inspector/commit/033d7caf2b3a53140e0680e7f042706dfc28b390))
* do not panic on unreadable certificate serial number ([5bc5c33](https://github.com/schubertcs/https_inspector/commit/5bc5c3388934510ed3ac93f004072dea4ca8e01d))
* escape control characters from server data in output ([4309fc0](https://github.com/schubertcs/https_inspector/commit/4309fc041b5a7004e3c4e2c868acc1a144453afa))
* exit with status 1 when a check reports an error ([b1f3bf2](https://github.com/schubertcs/https_inspector/commit/b1f3bf29b963e5aa937594cf5213ee908aadff9e))
* fail WebSocket check when server picks an unrequested subprotocol ([14037c6](https://github.com/schubertcs/https_inspector/commit/14037c660724aaa226157996c76f34e197ff929d))
* ignore CN when certificate has DNS SANs ([31da5c5](https://github.com/schubertcs/https_inspector/commit/31da5c54a2372de7ca904f6ce3a82fcf1267f3cb))
* include non-default port in WebSocket Host header ([a8943d0](https://github.com/schubertcs/https_inspector/commit/a8943d00a2a40cca2d3ecaa738901636ffb57adf))
* match IP address targets against IP SANs ([a29d219](https://github.com/schubertcs/https_inspector/commit/a29d219dbee296ac99800b18f8060321a997fcba))
* print check messages in the order they were reported ([823af15](https://github.com/schubertcs/https_inspector/commit/823af150b9e54630c215c364717931bc0dcbb0e8))
* reject plaintext http:// and ws:// targets ([8dee450](https://github.com/schubertcs/https_inspector/commit/8dee45050bb054ad2d255f5e18845b24c1b551a9))
* reject unsupported URL schemes ([f25f4ac](https://github.com/schubertcs/https_inspector/commit/f25f4acc6413f4a5f1fef9e0578d4c4cd3680389))
* reject wildcards directly above a single label ([fc641b9](https://github.com/schubertcs/https_inspector/commit/fc641b9150a42866a6c8b72d76c98d7c9800bdde))
* report untrusted certificate chains ([4653784](https://github.com/schubertcs/https_inspector/commit/4653784e821391fb103c7aede13bf40a5d151082))
* require label boundary in wildcard hostname match ([3e80cee](https://github.com/schubertcs/https_inspector/commit/3e80cee6da18cc4e741df8085581d8d48bad94dd))
* show root cause of connection errors on one line ([5dfab98](https://github.com/schubertcs/https_inspector/commit/5dfab988054c50faa72967781d1255fc123a8e21))
* try all resolved addresses when connecting ([85a9cb9](https://github.com/schubertcs/https_inspector/commit/85a9cb9e8073e175050ff74ab55049f3026b45d9))
* typo in trusted chain note ([fb0fff5](https://github.com/schubertcs/https_inspector/commit/fb0fff57e83885d2845cfcc4fdf21f7d187bf256))
* use correct check name in Basic Connection legacy TLS note ([e8f05c7](https://github.com/schubertcs/https_inspector/commit/e8f05c704f762ca086cec868ef8e8cc489237833))
