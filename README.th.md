# VAScope

**VA scan แบบ open source ที่รวมผลจากหลายเครื่องมือและตรวจทานกันในประเภทที่มีเครื่องมือเสริมกัน แล้วออกรายงาน Excel ที่ใส่ในรายงานส่งลูกค้าหรือผู้ตรวจได้**

[English](README.md)

เครื่องมือ VA แบบเสียเงินราคาสูงมาก และ scanner ตัวเดียวไม่ว่าจะดีแค่ไหนก็ยังหลุดบางข้อ และรายงานบางข้อที่ไม่มีอยู่จริง
VAScope ใช้เครื่องมือ open source หลายตัวสแกนและตรวจทานกันในประเภทที่มีเครื่องมือเสริมกัน เช่น dependency, secret และ web/API
รวมผลเป็นรายการเดียว จัดลำดับตามข้อมูลการโจมตีจริง แล้วออกรายงานที่ลูกค้าหรือผู้ตรวจอ่านได้

ขั้นตอน: สั่งสแกน → รวมผล → จัดลำดับ → **คนยืนยัน** → ออกรายงาน → สแกนซ้ำหลังแก้

![VAScope pipeline](docs/pipeline.svg)

## วิธีใช้

```bash
# ติดตั้งครั้งแรก (macOS)
git clone https://github.com/nuttakulsv/vascope.git && cd vascope
brew bundle                                          # ติดตั้ง scanner ทั้งหมดตาม Brewfile
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
python3.12 -m venv cache/wapiti && cache/wapiti/bin/pip install wapiti3==3.3.8   # สำหรับ active web scan

./scan.sh --check                                    # เช็กเครื่องมือ เวอร์ชัน และวันที่ของฐานข้อมูลช่องโหว่
./scan.sh --update                                   # อัปเดต Trivy DB + Java DB, Grype DB, nuclei templates, ZAP add-on (ต้องใช้ network)
./scan.sh --code /path/to/project                    # dependency + config + secret
./scan.sh --target https://app.example.com --auth-ref "PO-2026-001"           # เว็บ + network + TLS แบบไม่โจมตี
./scan.sh --scope scope.txt --auth-ref "PO-2026-001" --active                # เพิ่ม ZAP active scan + nuclei DAST + Wapiti
./scan.sh --target https://api.example.com --auth-ref "PO-2026-001" \
  --openapi https://api.example.com/api-json --header "Authorization: Bearer $TOKEN" --active   # API ที่ต้อง login
./scan.sh --code ./app --target https://app.example.com --auth-ref "..." --only web,secrets
./scan.sh --code ./app --target https://app.example.com --auth-ref "..." \
  --previous out/<รอบก่อน>/report.xlsx               # ทดสอบซ้ำหลังแก้ เทียบกับรายงานรอบก่อน
.venv/bin/python report.py out/<run>                 # ออกรายงานใหม่จากผลดิบเดิม (เขียนทับ report.xlsx)
```

- ผลอยู่ที่ `out/<เวลา UTC>/` รายงานคือ `report.xlsx` ตัวอย่างรายงานจริง: [docs/sample-report.xlsx](docs/sample-report.xlsx) (สแกน OWASP Juice Shop)
- ทุกครั้งที่สแกนเป้าหมาย ต้องใส่ `--auth-ref` (เลขอ้างอิงหนังสืออนุญาต) และเลขนี้จะแสดงในรายงาน
- ถ้าไม่ใส่ `--active` จะไม่ส่ง payload โจมตี มีแค่ probe, port scan, crawl, nuclei แบบไม่ intrusive และ ZAP passive
- `--openapi` ให้ ZAP นำเข้า spec (NestJS `/api-json`, Spring `/v3/api-docs`) ถ้าใส่ `--active` ด้วย VAScope จะเตรียม OpenAPI 3 แบบ JSON ครั้งเดียวให้ Nuclei DAST และ Wapiti ใช้ร่วมกัน server ทุกตัวต้องอยู่ใน scope และ spec ต้องไม่มีตัวแปรใน URL ของ server, `$ref` ภายนอก, `callbacks` หรือ `links` ถ้าโหลด spec ผ่าน URL ตัว URL เองต้องอยู่ใน origin ที่ได้รับอนุญาตด้วย Wapiti ใช้ spec นี้กับเว็บแรกที่ตรวจพบว่าเปิดให้บริการ
- `--active-minutes N` กำหนดเวลาของ ZAP active scan ตั้งแต่ 5 ถึง 1,440 นาที (ค่าเริ่มต้น 30 นาที) และกำหนด timeout ของ Nuclei OpenAPI อย่างน้อย 60 นาที ถ้าไม่ได้ระบุ `--wapiti-minutes` จะใช้เป็นเวลาของ Wapiti ด้วย
- `--wapiti-minutes N` กำหนดเวลาของ Wapiti ตั้งแต่ 5 ถึง 1,440 นาที แบ่งให้แต่ละเว็บที่เปิดให้บริการ อย่างน้อยเว็บละ 5 นาที แต่ละเว็บใช้เวลาหนึ่งในสิบสำหรับ crawl แล้วแบ่งเวลาที่เหลือให้ 3 โมดูลเท่า ๆ กัน แอปขนาดใหญ่ควรให้มากกว่า 30 นาที เช่น `--wapiti-minutes 90` โดย ZAP ยังใช้เวลาตาม `--active-minutes` เพราะเมื่อให้ ZAP สแกน OWASP Benchmark 90 นาทีบนเครื่อง RAM 8 GB heap ของ ZAP เต็ม
- `--rate N` กำหนดจำนวน request ต่อวินาทีของ nuclei (ค่าเริ่มต้น 50 ช่วง 1 ถึง 1000) เพิ่มค่าได้สำหรับระบบ lab หรือ staging ส่วนระบบ production ของลูกค้าควรใช้ค่าเริ่มต้น เว้นแต่เจ้าของระบบจะอนุญาต
- `--header` ใช้สแกนส่วนที่ต้อง login รับค่าผ่าน command line และใส่ซ้ำได้ Katana, Nuclei และ Wapiti อ่าน header จากไฟล์ชั่วคราว ส่วน ZAP รับเฉพาะ header ตัวแรกผ่าน environment variable สำหรับ hostname ของเว็บแรกที่ตรวจพบว่าเปิดให้บริการ
- URL ที่ crawl ได้หรือดึงจาก JS จะถูกตัดให้เหลือเฉพาะ origin ที่ได้รับอนุญาต ก่อนส่งให้ ZAP, Nuclei หรือ Wapiti ยิง
- nuclei ปิด OAST (`-ni`) และ Wapiti ตั้ง callback endpoint ของ payload เป็น `http://vascope.invalid/` จึงไม่มี callback ไปยัง server ของบุคคลที่สาม
- `--previous` ใช้ตอนทดสอบซ้ำหลังแก้ (เช่น VA Scan ปีละ 2 ครั้งตาม TOR) รายงานจะมีแผ่น "เทียบรอบก่อน" บอกว่าแต่ละข้อ ยังพบ / ใหม่ / แก้แล้ว / ไม่ได้ตรวจรอบนี้ ข้อจะนับว่า "แก้แล้ว" ได้ก็ต่อเมื่อเครื่องมือที่เคยเจอรันสำเร็จในรอบนี้ในขอบเขตเดียวกัน คือเว็บ host และ port นั้นตอบกลับในรอบนี้, ข้อ port ต้องมี port ที่ Nmap เห็นว่าเปิดบน host นั้นและ naabu กวาด port จนจบ, ใช้ `--active` และ login อย่างน้อยเท่ารอบก่อน (รายงานบันทึกโหมดนี้ไว้) และข้อ EOL ต้องมี SBOM, อ่าน Dockerfile กับไฟล์ระบุรุ่นได้ครบทุกไฟล์ และเทียบรุ่นของซอฟต์แวร์ตัวนั้นได้ ตัวที่เทียบรุ่นไม่ได้ เช่น `ubuntu:latest` หรือรุ่นที่เก่ากว่ารุ่นที่ endoflife.date มี จะแสดงชื่อในหน้าสรุปให้ผู้ตรวจดูเอง ถ้า `FROM` ใช้ตัวแปร จะใช้ค่าเริ่มต้นจาก `ARG` ที่ประกาศก่อน `FROM` บรรทัดแรก ถ้าไม่มีค่าเริ่มต้น หรือเขียนแบบ `${NODE:-20}` image นั้นจะนับว่ายังตรวจไม่ครบ นอกนั้นจะเป็น "ไม่ได้ตรวจรอบนี้" สถานะ ยืนยันแล้ว, False positive และ ยอมรับความเสี่ยง จากรอบก่อนจะถูกคงไว้เมื่อ CVE หรือ advisory ตรงกัน
- EPSS/KEV และข้อมูลรอบการสนับสนุนจาก endoflife.date ดาวน์โหลดทั้งชุดมาเก็บไว้ในเครื่อง รายการ CVE และรายการซอฟต์แวร์ของลูกค้าจึงไม่ถูกส่งออกไปที่ไหน
- ฐานข้อมูลที่เก่ากว่า 3 วันจะมีคำเตือน และรายงานจะแสดง "DB … เก่า N วัน" ควรตั้ง cron ให้รัน `./scan.sh --update` ทุกวัน
- Java/Spring ให้ใช้ `--code` ระบุ directory ที่มีไฟล์ JAR หรือ WAR ที่ build แล้ว เช่น `target/` เพื่อให้เห็น dependency ครบกว่าสแกนเฉพาะ `pom.xml`

### สิ่งที่ต่อเข้า `scan.sh` แล้ว

| ประเภท | ตัวหลัก | ตัวตรวจทาน |
|---|---|---|
| Dependency | Trivy (อ่านทั้ง lock file และ package ที่ติดตั้งแล้ว) | Grype (ใช้ SBOM จาก Syft) |
| Secret | Gitleaks | TruffleHog |
| รุ่นที่หมดการสนับสนุน (EOL) ของ framework, runtime และ base image | ข้อมูล endoflife.date เทียบกับ SBOM จาก Syft, image ใน Dockerfile และ compose, `.nvmrc`, `.node-version`, `.python-version` | – |
| Config (Dockerfile, K8s, Terraform) | Trivy | – |
| Source code ของเราเอง (SAST) | opengrep แบบตามข้อมูลข้ามฟังก์ชัน + rule Java ของ VAScope เอง (ถ้าไม่มี opengrep จะใช้ Semgrep CE แทน ดู "SAST rules" ใน README.md) | – |
| Web / API | ZAP (spider, ดึง endpoint จาก JS, OpenAPI, passive; active เมื่อใส่ `--active`) | Nuclei (template directory listing ของ VAScope เอง และเมื่อใส่ `--active` จะใช้ DAST ตรวจ URL ที่ค้นพบและมี query string กับ OpenAPI ที่เข้าเงื่อนไขข้างต้น); Wapiti (ตรวจ SQL/XPath injection, path traversal และ LDAP injection เมื่อใส่ `--active`) |
| Network | naabu + Nmap | Nuclei |
| TLS | testssl.sh | – |

template ของ VAScope ตรวจ URL หลักของเว็บ, URL ที่ค้นพบ และ directory แม่ รวมกันสูงสุด 2,000 รายการ

การตรวจ EOL ให้ High เมื่อผู้พัฒนาหยุดออกแพตช์ความปลอดภัยแล้ว และ Low เมื่อจะหยุดภายใน 2 ปีนับจากวันที่สแกน รุ่นที่อายุสั้นอยู่แล้วอย่าง Spring Boot จะถูกแจ้งเฉพาะเมื่อมีรุ่นใหม่กว่าที่ได้รับการสนับสนุนนานกว่า รุ่นล่าสุดจึงไม่ถูกแจ้ง
ข้อจำกัด: ตรวจได้เฉพาะสิ่งที่อยู่ใน source tree ไม่เห็นรุ่น Java ที่ server ใช้ (`pom.xml` ไม่ได้ระบุผู้ผลิต JDK) และไม่เห็น OS ของ server ถ้าต้องการให้ครอบคลุม ให้ใช้ `--code` ชี้ไปที่ image หรือ build output ที่ deploy จริง
SBOM (`sbom.cdx.json` แบบ CycloneDX) เก็บไว้ในโฟลเดอร์ผล ใช้ต่อกับ Dependency-Track หรือออกรายงานใหม่ได้

Wapiti ต้องใช้ Python 3.12 ขึ้นไป ติดตั้งตามคำสั่งด้านบนได้ทั้ง macOS และ Linux เมื่อใส่ `--active` จะรันต่อจาก ZAP
ระบบจะค้นหา Wapiti ใน `PATH` แล้วจึงตรวจ `cache/wapiti/bin/wapiti` หรือกำหนด executable โดยตรงผ่าน `VASCOPE_WAPITI`
หากกำหนดค่าที่ใช้รันไม่ได้ ระบบจะหยุดพร้อมแจ้งข้อผิดพลาด

กำหนด `VASCOPE_OPENGREP` เพื่อเลือก executable โดยตรง หากกำหนดค่าที่ใช้รันไม่ได้ ระบบจะหยุดพร้อมแจ้งข้อผิดพลาด
ถ้าไม่กำหนด ระบบจะค้นหา opengrep ใน `PATH` แล้วจึงตรวจ `cache/opengrep/opengrep` ถ้ายังไม่พบจะใช้ Semgrep CE

ใส่ชุด rule เพิ่มเติมไว้ที่ `cache/opengrep-rules` หรือกำหนด path ผ่าน `VASCOPE_SAST_RULES`
ชุด rule ภายนอกใช้ตรวจภาษาอื่นและตรวจ Java เพิ่มเติมใน CWE ที่ rule ของ VAScope ยังไม่ครอบคลุม (เช่น XXE, deserialization, SSRF)
สำหรับไฟล์ Java ระบบจะตัดผลจาก rule ภายนอกที่มี CWE ซ้ำกับ rule ของ VAScope ออก

ส่วนที่ยังไม่ได้ต่อเข้า เช่น Greenbone, DefectDojo, Dependency-Track และ Lynis อยู่ใน roadmap ตามตารางด้านล่าง

ผลวัดความแม่นเทียบกับเครื่องมือเสียเงินอยู่ใน [BENCHMARK.md](BENCHMARK.md) มีสคริปต์คำนวณคะแนน ความเห็นตรงกัน และความแม่นยำของ alert ใน OWASP Benchmark รวมถึงผลตรวจ Juice Shop จากไฟล์ผลสแกนของ VAScope
ส่วนตัวเลขของเครื่องมืออื่นมาจากแหล่งอ้างอิงที่ระบุไว้

| การทดสอบ | VAScope | ตัวเลขที่เผยแพร่ |
|---|---|---|
| OWASP Benchmark ฝั่ง source code (SAST, Youden) | **75** (ครึ่งที่ไม่ได้ใช้จูน rule ได้ 77) | SAST เชิงพาณิชย์ใน scorecard ของ OWASP ปี 2016 ได้ 17–33, ปี 2026 (ผู้ขายวัดเอง เรายังไม่ได้ตรวจซ้ำ) Snyk Code 72, CodeQL 62 |
| OWASP Benchmark ฝั่งแอปที่รันอยู่ (DAST, pooled informedness รวมทุกข้อทดสอบ) | **36.9** จากการรัน ZAP, Nuclei และ Wapiti ในรอบเดียวด้วย `--wapiti-minutes 90`; 34.2 จาก ZAP + Nuclei อย่างเดียว | Burp Suite Pro 35.1, ZAP 27.1, Acunetix 20.3 (งานวิจัย BTH ปี 2024) |
| OWASP Juice Shop 20.5.0 ช่องโหว่ที่ scanner ควรเจอ | **10 จาก 16** | ไม่มีเครื่องมือตัวไหนใน VAScope เจอเกิน 4 ตัวถ้าใช้ตัวเดียว |

ZAP + Nuclei เจอ 90% ของเทสต์ที่มี SQL injection จริง ส่วน Burp Pro เจอ 69% จุดแข็งฝั่งโค้ดคือการตรวจ crypto/hash/random ที่อ่อน
ZAP + Nuclei ไม่เจอ LDAP หรือ XPath injection เมื่อเพิ่ม Wapiti ด้วย `--wapiti-minutes 90` คะแนนเป็น 44 สำหรับ LDAP, 30 สำหรับ path traversal และ 40 สำหรับ XPath ผล LDAP และ "Possible …" ของ path traversal เป็นผลจากการอนุมานที่มีความน่าเชื่อถือระดับ "ต่ำ"
DAST ยังตรวจ DOM XSS, การ login หลายขั้นตอน หรือ business logic ไม่ได้ (AJAX spider และ rule DOM XSS ของ ZAP ไม่เจอ DOM XSS ใน Juice Shop จึงไม่ได้เปิดไว้ ดู BENCHMARK.md) ส่วน rule ของเราเองยังมีแค่ภาษา Java (ภาษาอื่นใช้ opengrep-rules)
rule Java ของ VAScope เขียนและจูนโดยดูเฉพาะข้อเลขคู่ของ OWASP Benchmark แล้ววัดข้อเลขคี่ทีหลังครั้งเดียว ได้ 77 ซึ่งสูงกว่าครึ่งที่จูน (71) เป็นหลักฐานสนับสนุนว่า rule ใช้กับข้อที่ไม่เคยเห็นระหว่างจูนได้ดี แต่ยังสรุปไม่ได้ว่าไม่มี overfitting เพราะมีข้อทดสอบที่คล้ายกันข้ามชุด
FindSecBugs ถูกทดลองแล้วไม่ช่วยเพิ่มผล (คะแนนลดลงเมื่อรวมกับ Semgrep) จึงไม่ได้ใส่เข้า pipeline
sqlmap ไม่ได้ใส่เข้า pipeline เพราะ license ของ sqlmap ถือว่าโปรแกรมที่สั่งรันแล้วอ่านผลของมันเป็น derived work (ใช้ตรวจยืนยันด้วยมือได้ตามปกติ)

**เทียบกับเครื่องมือเสียเงินแบบตัวต่อตัว:** ถ้ามี license หรือ trial ของ Burp Suite Pro, Nessus (รวม Nessus Essentials ที่ฟรี 5 IP),
Snyk หรือ SAST ที่ export SARIF ได้ (CodeQL, Snyk Code, Checkmarx, Veracode, SonarQube) ให้สแกนเป้าหมายเดียวกันแล้วใช้
`benchmark/compare.py` เทียบกับผลของ VAScope จะได้ว่าอะไรเจอทั้งคู่ อะไร VAScope เจอตัวเดียว และอะไรที่ VAScope พลาด
ส่วนการให้คะแนนในแล็บ ใช้ Burp XML และ SARIF ได้ทั้ง OWASP Benchmark และ Juice Shop ส่วน Snyk Open Source JSON ใช้ให้คะแนน dependency ใน Juice Shop ได้ และ Nessus ใช้เทียบผลกับ VAScope โดยตรง
ขั้นตอนอยู่ใน [BENCHMARK.md](BENCHMARK.md#compare-a-commercial-tool-yourself)

## ชุดเครื่องมือเต็ม (รวมส่วนที่อยู่ใน roadmap)

| ขั้นตอน | ใช้ (open source) | ทำอะไร | ได้อะไรไปใส่รายงาน | ถ้ามีงบ (เสียเงิน) |
|---|---|---|---|---|
| 1. หาเป้าหมาย | subfinder, httpx, naabu, Nmap, katana (+ Amass) | หา subdomain, เว็บ, port, service, URL | รายชื่อ asset ในหัวข้อขอบเขต | Censys ASM / Cortex Xpanse |
| 2. Network / Server | Greenbone CE + Nuclei | หา CVE ของ OS และ service | CVE, CVSS, plugin ID | **Nessus Professional** |
| 3. Web app | ZAP + Nuclei + Wapiti (OWASP Benchmark ได้ 36.9 เมื่อใช้ `--wapiti-minutes 90` และ 34.2 จาก ZAP + Nuclei อย่างเดียว) | หา XSS, SQLi, ค่าตั้งที่ผิด | CWE + หลักฐาน | **Burp Suite Professional** (Invicti/Acunetix ถ้าต้องการสแกนอัตโนมัติ) |
| 4. Dependency / Container | Trivy + Grype (Syft) | หา library และ image ที่มี CVE | CVE + เวอร์ชันที่ต้องอัปเกรด | Snyk / Black Duck |
| 5. SSL/TLS | testssl.sh + Nuclei | ตรวจ protocol, cipher, certificate | ผลการตั้งค่า TLS | ไม่ต้องซื้อ ใช้ตัวฟรีก็พอ |
| 6. Secret ที่หลุด | TruffleHog + Gitleaks | หา key/password ที่หลุด | ชื่อ rule, ไฟล์และบรรทัดที่พบ | GitGuardian |
| 7. ตรวจในเครื่อง | Lynis, OpenSCAP, Docker Bench | ตรวจ hardening เทียบ CIS | จำนวนข้อที่ผ่าน/ไม่ผ่าน CIS | CIS-CAT Pro (ของ CIS เอง) |
| 8. รวมผล | DefectDojo | ตัดผลซ้ำ ติดตามการแก้ ออกรายงาน | ตัวรายงาน + ผลสแกนซ้ำ | PlexTrac / DefectDojo Pro |
| 9. เฝ้าดูต่อเนื่อง | Dependency-Track | แจ้งเตือน CVE ใหม่ | ประวัติช่องโหว่ระหว่างรอบ | Snyk (ใช้ร่วมกับข้อ 4) |
| 10. วัดความแม่น | Juice Shop, DVWA, OWASP Benchmark | สแกนแอปที่รู้ช่องโหว่อยู่แล้ว | ตัวเลขยืนยันว่า scanner เจอจริง | จ้าง pentest บุคคลที่สามมาเทียบผล |
| ถ้าลูกค้าใช้ cloud / K8s | Prowler, Kubescape, kube-bench | ตรวจค่าตั้ง cloud และ Kubernetes | ผลเทียบ CIS | Wiz |
| สแกน source code (ต่อเข้าแล้ว) | opengrep + rule ของ VAScope (Java, MIT) | หาช่องโหว่ใน code | CWE + บรรทัดที่พบ | Checkmarx / Veracode / Snyk Code / Semgrep (เสียเงิน) |

ถ้ามีงบจำกัด ให้ซื้อ **Nessus Professional** กับ **Burp Suite Professional** ก่อน ทั้งสองตัวเป็นที่รู้จักของผู้ตรวจ และคิดราคาต่อคนหรือต่อเครื่อง ไม่ได้คิดตามจำนวน asset
ราคาให้ขอใบเสนอราคาจากผู้ขายโดยตรง เพราะเปลี่ยนบ่อยและต่างกันตามขนาดงาน

---

## ชุดที่ใช้ (เรียงตามขั้นตอน)

### 1. หาเป้าหมาย (Discovery)
ของที่ไม่รู้ว่ามีอยู่ก็จะไม่ถูกสแกน ขั้นนี้จึงต้องทำให้ครบก่อน

| เครื่องมือ | หน้าที่ | GitHub | License |
|---|---|---|---|
| subfinder | หา subdomain ทั้งหมด | github.com/projectdiscovery/subfinder | MIT |
| httpx | เช็กว่า host ไหนมีเว็บเปิดอยู่ และใช้ tech อะไร | github.com/projectdiscovery/httpx | MIT |
| naabu | สแกน port แบบเร็ว | github.com/projectdiscovery/naabu | MIT |
| Nmap | ระบุ service และเวอร์ชันของแต่ละ port | github.com/nmap/nmap | NPSL |
| katana | ไล่เก็บทุก URL และ endpoint ของเว็บ | github.com/projectdiscovery/katana | MIT |
| Amass | หา asset แบบลึก (ใช้กับลูกค้าที่มีโดเมนเยอะ) | github.com/owasp-amass/amass | Apache-2.0 |

### 2. สแกนช่องโหว่ด้วยเครื่องมือเสริมกัน
ผล Wapiti ที่อนุมานจากการตอบสนองที่เปลี่ยนไปจะได้ความน่าเชื่อถือระดับ "ต่ำ" และไม่นำไปตรวจทานกับผลของเครื่องมืออื่น ข้อที่เครื่องมืออย่างน้อย 2 ตัวเห็นตรงกัน หรือ ZAP มีความมั่นใจตั้งแต่ระดับ Medium ขึ้นไป จะได้ความน่าเชื่อถือระดับสูง ส่วนข้ออื่นจะขึ้นว่า "ต้องตรวจสอบ" สรุปจำนวนข้อที่ต้องให้คนตรวจสอบจะรวมข้อที่มีความน่าเชื่อถือระดับต่ำด้วย สถานะเริ่มต้นของทุกข้อคือ "ยังไม่ยืนยัน" แล้วให้ผู้ตรวจเป็นคนกำหนดสถานะการยืนยัน

| ประเภท | ตัวหลัก | ตัวตรวจทาน |
|---|---|---|
| Network / Server | Greenbone Community Edition (OpenVAS) | Nuclei |
| Web app | ZAP | Nuclei, Wapiti (`--active`) |
| Dependency / Container | Trivy | Grype (ใช้ Syft ทำ SBOM) |
| SSL/TLS | testssl.sh | Nuclei (ssl templates) |
| Secret ที่หลุด | TruffleHog (ปิดการทดสอบว่า key ยังใช้งานได้หรือไม่) | Gitleaks |

| เครื่องมือ | GitHub | License |
|---|---|---|
| Greenbone / OpenVAS | github.com/greenbone/openvas-scanner | GPL-2.0 |
| Nuclei | github.com/projectdiscovery/nuclei (template: projectdiscovery/nuclei-templates) | MIT |
| ZAP (เดิมชื่อ OWASP ZAP) | github.com/zaproxy/zaproxy | Apache-2.0 |
| Wapiti | github.com/wapiti-scanner/wapiti | GPL-2.0 (รันเป็นโปรแกรมแยก) |
| Trivy | github.com/aquasecurity/trivy | Apache-2.0 |
| Grype | github.com/anchore/grype | Apache-2.0 |
| Syft | github.com/anchore/syft | Apache-2.0 |
| testssl.sh | github.com/testssl/testssl.sh | GPL-2.0 |
| TruffleHog | github.com/trufflesecurity/trufflehog | AGPL-3.0 |
| Gitleaks | github.com/gitleaks/gitleaks | MIT |

Greenbone ให้สแกนแบบใส่ credential (SSH) ถ้าลูกค้าอนุญาต วิธีนี้จะเห็น patch level ที่การสแกนจากภายนอกมองไม่เห็น

VAScope ปิดการทดสอบว่า key ยังใช้ได้จริงหรือไม่ใน TruffleHog เพื่อเลี่ยงการส่งข้อมูลไปยังบริการภายนอก

### 3. ตรวจจากในเครื่อง (ต้องได้สิทธิ์เข้าเครื่อง)

| เครื่องมือ | หน้าที่ | GitHub | License |
|---|---|---|---|
| Lynis | ตรวจการ hardening ของ Linux server | github.com/CISOfy/lynis | GPL-3.0 |
| OpenSCAP | ตรวจค่าตั้งเทียบกับ CIS Benchmark (ใช้มาตรฐาน SCAP ของ NIST) | github.com/OpenSCAP/openscap | LGPL-2.1 |
| Docker Bench for Security | ตรวจค่าตั้งของ Docker host ตาม CIS (repo อัปเดตล่าสุดเมื่อ 2026-06 ช้ากว่าตัวอื่น) | github.com/docker/docker-bench-security | Apache-2.0 |

### 4. รวมผลและเฝ้าดูต่อเนื่อง

| เครื่องมือ | หน้าที่ | GitHub | License |
|---|---|---|---|
| DefectDojo | รวมผลจากทุกตัว ตัดผลซ้ำ ติดตามการแก้ ออกรายงาน | github.com/DefectDojo/django-DefectDojo | BSD-3-Clause |
| Dependency-Track | รับ SBOM ไปครั้งเดียว แล้วแจ้งเตือนเองเมื่อมี CVE ใหม่กระทบ library ที่ใช้อยู่ | github.com/DependencyTrack/dependency-track | Apache-2.0 |

### 5. วัดความแม่นของระบบเรา (ใช้ภายในเท่านั้น)
นำ pipeline ไปสแกนแอปที่ตั้งใจทำให้มีช่องโหว่ แล้ววัดว่าเราเจอได้กี่ข้อจากที่รู้อยู่แล้วว่ามี
ให้รันทุกครั้งที่เปลี่ยนเครื่องมือหรือเวอร์ชัน และเก็บตัวเลขไว้เป็นหลักฐานว่าระบบเชื่อถือได้
**แอปพวกนี้ให้รันในเครื่องหรือ network ปิดเท่านั้น ห้ามเปิดออก internet**

| แอป | ใช้วัด | GitHub | License |
|---|---|---|---|
| OWASP Juice Shop | สแกนเว็บ (ZAP, Nuclei) | github.com/juice-shop/juice-shop | MIT |
| DVWA | สแกนเว็บ (ZAP, Nuclei) | github.com/digininja/DVWA | GPL-3.0 |
| OWASP Benchmark | ความแม่นของ DAST/SAST (มีคำตอบให้เทียบ) | github.com/OWASP-Benchmark/BenchmarkJava | GPL-2.0 |

---

## ใช้เมื่อลูกค้ามีระบบแบบนั้น

| เครื่องมือ | ใช้เมื่อ | GitHub | License |
|---|---|---|---|
| Prowler | ลูกค้าใช้ AWS, GCP หรือ Azure | github.com/prowler-cloud/prowler | Apache-2.0 |
| Kubescape | ลูกค้าใช้ Kubernetes | github.com/kubescape/kubescape | Apache-2.0 |
| kube-bench | ลูกค้าใช้ Kubernetes (ตรวจตาม CIS) | github.com/aquasecurity/kube-bench | Apache-2.0 |
| Semgrep CE / Opengrep (engine) | สแกน source code (ต่อเข้าแล้ว) engine ทั้งคู่เป็น LGPL ใช้ได้ ข้อจำกัดอยู่ที่ชุด rule: rule ของ Semgrep ใช้ได้เฉพาะภายใน ส่วน opengrep-rules ติด Commons Clause | github.com/semgrep/semgrep, github.com/opengrep/opengrep | LGPL-2.1 |

## ไม่ใช้ (พร้อมเหตุผล)

- **WPScan**: ถ้าใช้เชิงพาณิชย์ต้องซื้อ license
- **Nikto**: ฐานข้อมูลของมันไม่ได้อยู่ใต้ GPL และถ้าใช้เชิงพาณิชย์มีเงื่อนไขแยก (cirt.net/Nikto-Licensing) นอกจากนั้นงานทับกับ Nuclei
- **sslyze**: งานทับกับ testssl.sh
- **Checkov**: Trivy ตรวจ IaC ได้อยู่แล้ว
- **OSV-Scanner**: Grype ทำหน้าที่ตรวจทาน Trivy อยู่แล้ว
- **Nessus Essentials**: ไม่ใช่ open source ใช้ได้แค่เทียบผลกับ Greenbone (ฟรีไม่เกิน 5 IP, license 30 วัน ตามเอกสาร Tenable ณ 2026-12-19; Essentials Plus 20 IP)

---

## ทำให้รายงานเชื่อถือได้

รายงาน Excel ของ VAScope แสดงคะแนน CVSS และ EPSS เมื่อมีข้อมูล โดยเว้นช่องคะแนนไว้เมื่อไม่มีข้อมูล
ส่วน CVSS vector และเวอร์ชันที่ใช้ ต้องระบุเพิ่มเติมในรายงานส่งลูกค้า

### ทุก finding ต้องมีข้อมูลเหล่านี้
- รหัส finding ของเรา, ชื่อ, ระดับความรุนแรง
- คะแนน CVSS พร้อม vector และระบุเวอร์ชันที่ใช้ (v3.1 หรือ v4.0)
- Asset ที่ได้รับผลกระทบ (host / URL / port)
- CVE และ/หรือ CWE
- หลักฐาน: request/response, screenshot หรือ output ของเครื่องมือ
- เครื่องมือที่เจอ + เวอร์ชัน + template/plugin ID
- สถานะ: ยืนยันโดยคนแล้ว หรือยังไม่ยืนยัน (**ข้อที่เป็น High/Critical ต้องยืนยันทุกข้อก่อนใส่รายงาน**)
- ลำดับความสำคัญ: ดู CVSS (ความรุนแรง) + EPSS (โอกาสถูกใช้โจมตีจริง) + อยู่ใน CISA KEV หรือไม่ (กำลังถูกโจมตีอยู่จริง)
- วิธีแก้ + ลิงก์อ้างอิง

### ทุกรายงานต้องมีหัวข้อเหล่านี้
- สรุปสำหรับผู้บริหาร: จำนวนช่องโหว่แยกตามระดับความรุนแรง
- ขอบเขต + หลักฐานว่าได้รับอนุญาต + ช่วงวันเวลาที่สแกน
- วิธีการ โดยอ้างมาตรฐาน: NIST SP 800-115, OWASP WSTG / OWASP Top 10, CIS Benchmarks
- รายชื่อเครื่องมือ + เวอร์ชัน + วันที่ของฐานข้อมูลช่องโหว่ (Greenbone feed, Nuclei templates, Trivy DB) เพื่อให้ทำซ้ำได้
- ข้อจำกัด: สิ่งที่ไม่ได้สแกน, VA ไม่ใช่ pentest, ผลถูกต้อง ณ วันที่สแกนเท่านั้น
- ผลการสแกนซ้ำหลังแก้

รายงานของ VAScope มีคอลัมน์ OWASP Top 10:2025 ที่จับคู่จาก CWE ตามตารางทางการของ OWASP และหน้าสรุปนับจำนวนแยกตามหมวดและระดับ
Dependency และ EOL จัดเป็น A03 (Software Supply Chain Failures), Config ที่ไม่มี CWE เป็น A02 และ TLS เป็น A04
ส่วนผลการสแกนซ้ำหลังแก้ ได้จาก `--previous` (แผ่น "เทียบรอบก่อน")
scanner ตรวจหมวด A01 (สิทธิ์ตามบทบาท, IDOR), A06, A09 และ A10 ได้เพียงบางส่วน ถ้าลูกค้าต้องการผลทดสอบตาม OWASP Top 10 ต้องให้คนตรวจหมวดเหล่านี้เพิ่ม

---

## ข้อควรระวัง

- สแกนได้เฉพาะระบบของเราเอง หรือระบบที่ได้รับอนุญาตเป็นลายลักษณ์อักษร
- ดาวน์โหลดจาก Releases ของ repo ทางการเท่านั้น ระบุเวอร์ชันให้ชัด (ไม่ใช้ `latest`) และตรวจ checksum หรือ signature
- License:
  - AGPL (TruffleHog): ใช้ตามเดิมไม่มีภาระ แต่ถ้าแก้โค้ดแล้วเปิดให้คนอื่นใช้ผ่านเครือข่าย ต้องเปิดโค้ดส่วนที่แก้
  - NPSL (Nmap): ถ้าจะแจกจ่ายหรือฝัง Nmap ไปในซอฟต์แวร์ที่ขาย ต้องซื้อ OEM license
  - rule ของ VAScope (`rules/`, ตอนนี้มี Java): MIT ใช้ในงาน VA ที่เก็บเงินลูกค้าได้
  - opengrep-rules (ใช้ตรวจภาษาอื่นและตรวจ CWE เพิ่มเติมใน Java): LGPL-2.1 + Commons Clause ห้ามขายสินค้าหรือบริการที่คุณค่าหลักมาจาก rule ชุดนี้ ก่อนใช้ในงาน VA ที่เก็บเงินลูกค้าควรให้ทนายดู
  - Semgrep registry rules: ใช้ได้เฉพาะภายในองค์กร ห้ามใช้ให้บริการผู้อื่น
  - ถ้าจะขายเป็นบริการ ให้เช็ก license ของทุกตัวอีกครั้ง
- PCI DSS external scan ต้องใช้ ASV ที่ได้รับรองเท่านั้น สแกนเองแทนไม่ได้
- ถ้าลูกค้าเป็นหน่วยงานรัฐหรือต้องผ่านผู้ตรวจ ให้ถามก่อนว่าต้องการรายงานรูปแบบไหน และยอมรับรายงานที่เราทำเองหรือไม่
