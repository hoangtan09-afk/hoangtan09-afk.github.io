---
title: "ShadowRoast"
date: 2026-11-14 00:00:00 +07000
categories: [SIEM]
---


## I. Bối cảnh & Mục tiêu điều tra (Incident Overview & Scope)

As a cybersecurity analyst at TechSecure Corp, you have been alerted to unusual activities within the company's Active Directory environment. Initial reports suggest unauthorized access and possible privilege escalation attempts.

Your task is to analyze the provided logs to uncover the attack's extent and identify the malicious actions taken by the attacker. Your investigation will be crucial in mitigating the threat and securing the network.


![](/assets/img/posts/2026-11-14-ShadowRoast/2026-11-14-16-30-59.png)


Điều tra và phân tích các hoạt động độc hại trong môi trường Active Directory thông qua việc phân tích log và sử dụng các truy vấn trên nền tảng Splunk, nhằm xác định các kỹ thuật như truy cập ban đầu, duy trì sự hiện diện, di chuyển ngang trong hệ thống và đánh cắp dữ liệu.

Với vai trò là một SOC Analyst, chúng ta sẽ được cung cấp hệ thống để phục vụ mục đích điều tra và dựng lại dòng sự kiện chuỗi tấn công. Thông thường để có `foothold` trong môi trường Active Directory, attacker sẽ dùng một file nào đó cho giai đoạn `initial access`. Và việc tìm ra đó là file nào sẽ cung cấp được cái nhìn đầu tiên và gốc rễ của cuộc tấn công.

<br>

## II. Phân tích chi tiết chuỗi tấn công (Incident Investigation & Analysis)

### 1. Initial Access & Defense Evasion (Truy vết điểm xâm nhập ban đầu)

Sau một lúc mò mẫm trong Splunk thông qua các fields mình cho là có ích và tự tay lọc đi các giá trị nhiễu để thu hẹp dần phạm vi tìm kiếm, mình đã tìm ra được query phù hợp như hình bên dưới

![](/assets/img/posts/2026-11-14-ShadowRoast/2026-11-14-16-18-56.png)

```text
index=shadowroast *file* *.exe winlog.event_data.Image != NULL "winlog.event_data.Image"!="C:\\Windows\\system32\\svchost.exe" winlog.event_data.CommandLine!=NULL
| table _time winlog.event_data.Image winlog.event_data.CommandLine winlog.event_data.ParentCommandLine      
| sort _time
```

Query này sẽ loại bỏ những log có giá trị NULL ở các fields đã liệt kê, sau đó gom kết quả thành bảng để tiện cho việc nhìn và theo dõi. Lượn qua một vài trang log thì mình đã phát hiện được file đáng ngờ

![](/assets/img/posts/2026-11-14-ShadowRoast/2026-11-14-16-20-54.png)


Tại sao nó là file đáng ngờ? Hãy nhìn tiếp hình bên dưới
![](/assets/img/posts/2026-11-14-ShadowRoast/2026-11-14-16-24-09.png)

file này thực chất đã được đổi tên, tên gốc hiển thị là `ab.exe`. Tên này giống với một mã độc có họ `cryptz` đã được báo cáo trên TI platform như VirusTotal. Nhưng có điều mình đã thử tra mã hash này trên VirusTotal nhưng không có kết quả nào

![](/assets/img/posts/2026-11-14-ShadowRoast/2026-11-14-16-26-29.png)

Có nghĩa là nhiều khả năng attacker cố tình thay đổi nội dung file mã độc để cho ra mã hash hoàn toàn khác nhằm né tránh việc bị phát hiện thông qua IOC này. Hoặc nó cũng có thể là một file hoàn toàn vô hại? Nhưng có một nguyên tắc mà dân bảo mật luôn bắt buộc phải tuân theo đó là **mọi artifact nên được coi là độc hại cho đến khi chứng minh được nó vô hại!**

<br>

### 2. Persistence (Duy trì sự hiện diện trên hệ thống)

Nếu việc thực thi file này để có được foothold trong hệ thống, liệu attacker có thiết lập registry key để duy trì sự hiện diện không? Để kiểm tra dấu hiệu này, mình tận dụng tên file độc hại đã tìm được là `AdobeUpdater.exe`. Kết hợp với keyword `reg` liên quan đến các registry key cho ra query như sau

![](/assets/img/posts/2026-11-14-ShadowRoast/2026-11-15-20-48-02.png)

Kết quả cho ra một kết quả nhưng không có dấu hiệu thực thi lệnh. Nhưng cần phải xem chi tiết log có gì

![](/assets/img/posts/2026-11-14-ShadowRoast/2026-11-15-20-50-08.png)

Nhìn vào field `TargetObject` mình đã thấy ngay rằng đây là biểu hiện đặc trưng của hành vi persistence thông qua đường dẫn `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`. Đây là `Registry Run Key`, cho phép chương trình tự động thực thi khi người dùng đăng nhập Windows. Và tên của `Registry Run Key` được tạo bởi attacker ở đây để duy trì persistence là `wyW5PZyF`

<br>

### 3. Credential Access & Privilege Escalation (Khai thác thông tin xác thực & Leo thang đặc quyền)

#### 3.1. AS-REP Roasting (`Rubeus` ngụy trang `BackupUtility.exe`)

Sau khi tìm được giá trị đáng ngờ trong Registry Key, mình quyết định quay lại truy vết thêm các đường dẫn thư mục người dùng có thể được sử dụng để làm nơi chứa payload hoặc tool phục vụ mục đích tấn công khác. Sử dụng lại query cũ

```text
index=shadowroast *file* *.exe winlog.event_data.Image != NULL "winlog.event_data.Image"!="C:\\Windows\\system32\\svchost.exe" winlog.event_data.CommandLine!=NULL
| table _time winlog.event_data.Image winlog.event_data.CommandLine winlog.event_data.ParentCommandLine      
| sort _time
```

Ở ngay bên dưới log đã ghi nhận việc thực thi file `AdobeUpdater.exe`, mình có thấy một file lạ có tên `BackupUtility.exe` được lưu trữ lại đường dẫn `C:\Users\Default\AppData\Local\Temp\`

![](/assets/img/posts/2026-11-14-ShadowRoast/2026-11-15-21-03-40.png)

**Red flag** nằm ở câu lệnh dùng để chạy file này, có tham số `asreproast` và `hashcat`, cho thấy dấu hiệu rõ ràng attacker đang thực hiện `AS-REP Roasting`. Đây là kỹ thuật tấn công lợi dụng các tài khoản AD bị tắt tính năng tính năng xác thực để thu thập `password hash` từ DC và tiến hành offline cracking mà không cần có sẵn thông tin đăng nhập hợp lệ

Ngoài ra khi xem chi tiết log, nhận thấy rằng file `BackupUtility.exe` vốn là `Rubeus.exe` nhưng đã được đổi tên

![](/assets/img/posts/2026-11-14-ShadowRoast/2026-11-15-21-10-47.png)

`Rubeus` được bến là tool chuyên dùng để tương tác và khai thác cơ chế xác thực Kerberos trong môi trường AD. Ngoài ra nó còn được sử dụng để leo thang đặc quyền và thu thập thông tin trái phép

<br>

#### 3.2. LSASS Dumping & Chiếm quyền tài khoản (`Mimikatz` ngụy trang `DefragTool.exe`)

Tiếp tục quay lại query cũ, mình tiếp tục nhìn được file thực thi lạ được lưu trữ trong đường dẫn `C:\Users\Default\AppData\Local\Temp\`

![](/assets/img/posts/2026-11-14-ShadowRoast/2026-11-15-21-45-39.png)

Dựa theo cột `winlog.event_data.User`. Sau khi thực thi `DefragTool.exe` ở lần thứ nhất với vai trò `SYSTEM`, qua lần thứ hai thì thực thi với vai trò user `tcooper`. Mình nghi ngờ có dấu hiệu thu thập thông tin user khác thành công từ việc thực thi `DefragTool.exe`. Mình phải xem file này thực chất là file gì

![](/assets/img/posts/2026-11-14-ShadowRoast/2026-11-15-21-48-56.png)

Vậy là đã có kết quả! File này thực chất là công cụ `Mimikatz` được đổi tên để ngụy trang. `Mimikatz` là công cụ được biết đến chuyên dùng để thu thập thông tin xác thực từ bộ nhớ `lsass` của Windows. Từ các dữ kiện trên, mình kết luận được `tcooper` là tài khoản đã bị chiếm quyền thành công bởi attacker

<br>

### 4. Active Directory Manipulation (Thao túng miền Active Directory - Kỹ thuật DCShadow)

Mọi chuyện trở nên khá thú vị khi mình bắt đầu điều tra dấu hiệu DC giả mạo và thao túng dữ liệu Active Directory. Mình đã sử dụng Event ID `4929` để điều tra. Event này ghi nhận **một nguồn sao chép (replication source) của AD bị loại bỏ khỏi cấu hình replication** trên Domain Controller (DC)

```text
index=shadowroast AND event.code=4929
```

![](/assets/img/posts/2026-11-14-ShadowRoast/2026-11-16-10-37-06.png)

Phân tích các trường thông tin cho thấy `DC01.CORPNET.local` là Domain Controller đích (Destination DRA), trong khi `Office-PC.CORPNET.local` xuất hiện tại trường `Source Address`. Điều này đáng nghi ngờ vì một máy workstation xuất hiện trong hoạt động liên quan đến replication của Domain Controller.

Hoạt động này phù hợp với kỹ thuật `DCShadow`, trong đó attacker có thể sử dụng công cụ `Mimikatz` để giả mạo một Domain Controller, thực hiện thay đổi dữ liệu Active Directory thông qua cơ chế replication, sau đó loại bỏ các dấu vết đăng ký của Domain Controller giả.

<br>

### 5. Lateral Movement & Remote Access Setup (Thiết lập kết nối từ xa WinRM & RDP)

Sau khi thực thi `Mimikatz` dưới cái tên `DefragTool.exe` với vai trò user `tcooper`, mình đã ghi nhận có một sự khởi chạy kết nối từ xa bởi attacker thông qua việc gọi file `wsmprovhost.exe`. File này xuất hiện khi có quản trị từ xa hoặc dùng để chạy các lệnh powershell từ xa gửi đến máy

![](/assets/img/posts/2026-11-14-ShadowRoast/2026-11-16-10-47-22.png)

Không những vậy, attacker còn chủ động bật Remote Desktop (RDP) trên máy Windows bằng cách chỉnh sửa Windows Registry thông qua lệnh `reg add "hklm\system\currentcontrolset\control\terminal server" /f /v fDenyTSConnections /t REG_DWORD /d 0`. Giải thích sơ về lệnh này, cần chú ý các giá trị cụ thể sau:
- `/v fDenyTSConnections`: Chọn giá trị Registry kiểm soát việc cho phép kết nối RDP
- `/d 0`: Đặt giá trị bằng 0

Giá trị `fDenyTSConnections` hoạt động như sau:
- 0: Cho phép kết nối Remote Desktop.
- 1: Từ chối kết nối Remote Desktop.

Do đó, việc đặt /d 0 sẽ chuyển cấu hình Windows sang trạng thái cho phép RDP

<br>

### 6. Collection & Exfiltration Preparation (Thu thập và chuẩn bị rò rỉ dữ liệu)

Khi đã hoàn tất việc thiết lập kết nối từ xa, thông thường attacker khi xong bước này mục đích chuẩn bị cho việc nén file để vận chuyển ra ngoài mạng doanh nghiệp, hay còn được gọi là rò rỉ dữ liệu. Mình có thể xem liệu có file nào được nén để chuẩn bị cho việc rò rỉ dữ liệu bằng cách query các file có đuôi `.zip`

```text
index=shadowroast *.zip
```

Sau khi query chỉ có duy nhất một kết quả (môi trường thực tế có thể rất nhiều file .zip và cần điều tra thêm, đây chỉ là môi trường lab)

![](/assets/img/posts/2026-11-14-ShadowRoast/2026-11-16-11-18-17.png)

Có thể thấy rằng file `CrashDump.zip` được tạo ra (Sysmon Event Id 11) trên File Server bởi tài khoản user `tcooper` vốn đã bị chiếm quyền trước đó. Đây là dấu hiệu mạnh mẽ rằng file `CrashDump.zip` đã được attacker tạo ra sau khi nén các tệp tin bảo mật của doanh nghiệp và chuẩn bị cho quá trình rò rĩ dữ liệu nội bộ ra bên ngoài.

<br>

## III. Kết luận (Incident Conclusion)

Qua quá trình phân tích và điều tra sự cố, toàn bộ chuỗi hành vi tấn công của attacker trong môi trường Active Directory đã được làm sáng tỏ:

1. **Initial Access & Persistence:** Attacker xâm nhập ban đầu thông qua file độc hại ngụy trang `AdobeUpdater.exe` (tên gốc `ab.exe`), sau đó duy trì sự hiện diện lâu dài bằng `Registry Run Key` mang tên `wyW5PZyF`.
2. **Credential Access & Privilege Escalation:** Attacker lưu trữ và thực thi các công cụ tấn công đã được đổi tên tại thư mục `C:\Users\Default\AppData\Local\Temp\`:
   - Sử dụng `BackupUtility.exe` (`Rubeus`) để tấn công **AS-REP Roasting**, nhắm vào các tài khoản không yêu cầu xác thực Kerberos trước.
   - Sử dụng `DefragTool.exe` (`Mimikatz`) để trích xuất thông tin xác thực từ bộ nhớ tiến trình `lsass`, từ đó chiếm quyền thành công tài khoản người dùng `tcooper`.
3. **Active Directory Manipulation (DCShadow):** Bằng việc tận dụng `Mimikatz`, attacker thực hiện kỹ thuật **DCShadow** (ghi nhận qua Event ID `4929`), biến máy trạm `Office-PC` thành Domain Controller giả lập để đẩy dữ liệu sao chép trái phép tới `DC01`, can thiệp trực tiếp cấu trúc Active Directory mà không qua quy trình thông thường.
4. **Lateral Movement & Remote Access:** Kích hoạt kết nối quản trị từ xa qua **WinRM** (`wsmprovhost.exe`) và sửa đổi Registry (`fDenyTSConnections = 0`) để mở cổng **Remote Desktop (RDP)**.
5. **Collection & Exfiltration Preparation:** Tài khoản bị chiếm quyền `tcooper` đã nén các tài liệu mật trên File Server thành tệp tin `CrashDump.zip` nhằm chuẩn bị cho việc trích xuất và rò rỉ dữ liệu nội bộ ra bên ngoài.

**Đánh giá chung:** Cuộc điều tra đã bóc tách rõ ràng các kỹ thuật lẩn tránh (Defense Evasion) tinh vi như Masquerading (đổi tên các tool phổ biến `Rubeus`, `Mimikatz`), sửa đổi mã hash để tránh bị phát hiện qua Threat Intelligence, và giả mạo Domain Controller (DCShadow). Bằng cách khai thác hiệu quả các trường dữ liệu trên Splunk (Sysmon, Windows Event Logs), toàn bộ dòng thời gian và phạm vi ảnh hưởng của sự cố đã được tái hiện, tạo cơ sở vững chắc cho các biện pháp cô lập và khắc phục sự cố.
