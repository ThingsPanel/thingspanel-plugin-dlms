# Third-party notices

The first-party adapter is Apache-2.0. Third-party material retains its original terms. Full license texts and original notices are kept under third_party/licenses and vendor; do not remove them from source or binary deliveries.

| Module | Fixed version | Applicable license / origin |
|---|---|---|
| gitlab.com/circutor-library/gosem | v1.3.5, commit 4d77d169a4e985a9520017a0a7fc4cac0149e0b2 | MIT; nyot 2022, Circutor 2022; per-file Circutor 2023/2022 headers preserved |
| github.com/thingspanel/device-connector-sdk-go | v1.1.0 | Apache-2.0 by owner's explicit authorization; original published archive did not carry a LICENSE; local source snapshot now includes the standard text |
| github.com/eclipse/paho.mqtt.golang | v1.5.0 | EPL-2.0 / EDL-1.0 dual license; this candidate chooses EDL-1.0; preserve LICENSE, edl-v10, epl-v20, NOTICE.md |
| github.com/gorilla/websocket | v1.5.3 | BSD-2-Clause |
| golang.org/x/net | v0.27.0 | BSD-3-Clause; PATENTS retained |
| golang.org/x/sync | v0.7.0 | BSD-3-Clause; PATENTS retained |

MIT gosem is used only to encode plain AARQ and class/OBIS GET/GET-NEXT requests. Its general incoming decoder, high-level client, TCP, serial, wrapper and optional protocol services are not called by this adapter. The vendored dlms/axdr packages retain their full upstream source and headers; presence of additional upstream APIs does not add them to the adapter's supported configuration.

Sources: https://gitlab.com/circutor-library/gosem/-/tree/4d77d169a4e985a9520017a0a7fc4cac0149e0b2 ; https://github.com/nyotiemon/gosem . Original MIT copyright and permission text is unchanged in third_party/licenses/gitlab.com/circutor-library/gosem@v1.3.5/LICENSE .

Standard-library code and the Go toolchain are covered by the Go distribution's BSD-3-Clause license; the actual go1.26.2 toolchain LICENSE used for these local binaries is retained at third_party/licenses/go-toolchain@go1.26.2/LICENSE. The Dockerfile copies a CA trust bundle from its Go build base; actual base-image and certificate delivery composition must be checked when a future image is built. No container image has been built or distributed by this candidate task.
