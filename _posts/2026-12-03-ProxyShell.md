---
title: "ProxyShell"
date: 2026-12-03 00:00:00 +07000
categories: [SIEM]
---


## I. Bối cảnh sự cố & Mục tiêu điều tra (Incident Overview)

Some employees from your company reported that they can’t log into Outlook. The Exchange system admin also reported that he can’t log in to the Exchange Admin Center. After initial triage, they discovered some weird readme files settled on the Exchange server. Below is a copy of the ransomware note.

![](/assets/img/posts/2026-12-03-ProxyShell/2026-12-03-21-37-51.png)

Below are the error messages that the Exchange admin and employees see when they try to access anything related to Exchange or Outlook. You are assigned to investigate this situation. Use Splunk to answer the questions below regarding the Conti ransomware. Good luck!

Exchange Control Panel

![](/assets/img/posts/2026-12-03-ProxyShell/2026-12-03-21-39-24.png)

Outlook Web Access

![](/assets/img/posts/2026-12-03-ProxyShell/2026-12-03-21-39-32.png)


<br>

Hôm nay mình sẽ có cơ hội được chạm mặt với một trong những dòng ransomware khét tiếng, theo như mình được biết thì Conti ransomware đã khai thác chuỗi 3 CVE liên tiếp còn được biết với cái tên `ProxyShell`, mình sẽ đi sâu và điều tra chuỗi hành vi của mã độc tống tiền này.

<br>

## II. Phân tích chi tiết quá trình điều tra (Investigation & Analysis)

### 1. Truy vết dòng lệnh bất thường & Defense Evasion (Splunk Triage)

Khi quan sát log trong một hệ thống như `Splunk`, các trường mình quan tâm gồm `CommandLine`, `ParentCommandLine`, `Image`. Vì vậy việc đầu tiên mình làm là dựng lên một `table` để quan sát toàn bộ diễn biến các dòng lệnh đã được thực thi theo timeline. Sau một hồi lọc đi các giá trị nhiễu và sạch thì mình thu được query tạm thời như sau:

```text
index=* CommandLine!=null CommandLine!=*splunk* Image!=*splunk* ParentCommandLine!=*splunk*
| table _time CommandLine ParentCommandLine Image
```

Khi query với cú pháp trên, đập vào mắt mình là 2 red flag rất rõ rệt ở hai mốc thời gian là `2021-09-08 12:51:51`, `2021-09-08 12:51:52` minh chứng cho việc hệ thống đã bị tác động/compromised

![](/assets/img/posts/2026-12-03-ProxyShell/2026-12-03-21-52-05.png)

Thông qua vài phút tìm hiểu, mình hiểu được đây là lệnh tắt AMSI, tắt **Script Block Logging** và giải nén **Gzip** để nạp Cobalt Strike stager lên RAM. Nhưng đó chưa phải vấn đề cần quan tâm ngay lúc này, mình cần phải tìm ra file ransomware dạng final payload gây ra chuỗi hành vi này.

<br>

### 2. Xác định Ransomware Payload & Tác động mã hóa (Conti Payload & Impact)

Sau vài phút dạo chơi thì mình đã tìm ra file đáng ngờ tồn tại trên hệ thống ghi nhận tại mốc thời gian `2021-09-08 13:05:32`

![](/assets/img/posts/2026-12-03-ProxyShell/2026-12-03-21-56-31.png)

Nhìn là biết ngay có file nào đó đang giả dạng file `cmd.exe` hợp lệ của Windows, red flag ở đây là vị trí file rất rất không bình thường. Bây giờ xem hash của file giả dạng `cmd.exe` và tra cứu trên nền tảng Threat Intelligence có thể sẽ vạch trần sự thật

Mình thu được hash MD5 như dưới:

```text
290C7DFB01E50CEA9E19DA81A781AF2C
```

Và đúng như dự đoán, tra trên `VirusTotal` đã lộ rõ bản chất của file giả mạo này

![](/assets/img/posts/2026-12-03-ProxyShell/2026-12-03-22-00-34.png)

VirusTotal xác nhận đây là Conti ransomware, cùng với đó là 62/70 security vendors khác đều báo cáo đây là mã độc, cụ thể là mã độc tống tiền. Vậy đến đây, đã xác định được vị trí của mã độc tống tiền nằm ở đường dẫn:

```text
C:\Users\Administrator\Documents\cmd.exe
```

Không lâu sau đó, bắt đầu tại mốc thời gian `2021-09-08 13:05:45`, mình ghi nhận được file có tên `readme.txt` được lưu trữ tại nhiều đường dẫn khác nhau. Và đây chính là file đề bài đã nhắc đến, file này chứa mọi thông tin victim cần biết để thực hiện chuộc tiền để lấy lại dữ liệu, hành vi đặc trưng của mã độc tống tiền

![](/assets/img/posts/2026-12-03-ProxyShell/2026-12-04-20-20-40.png)

Việc xuất hiện hàng loạt các file hướng dẫn chuộc tiền để lấy lại dữ liệu cho thấy file ransomware đã được thực thi thành công và toàn bộ file nằm trên máy victim tính đến thời điểm hiện tại đã bị mã hóa

<br>

### 3. Tạo tài khoản duy trì quyền truy cập (Persistence - Account Creation)

Quay trở lại với câu query cũ, ngay trước sự xuất hiện của file `cmd.exe` giả mạo, attacker đã thực hiện hành vi thêm người dùng có tên `securityninja` vào hai nhóm `Administrators` và `Remote Desktop Users` tại hai thời điểm `2021-09-08 13:04:10` và `2021-09-08 13:04:11` thông qua hai câu lệnh

```text
net  localgroup administrators securityninja  /add
net  localgroup "Remote Desktop Users" "securityninja" /add
```

![](/assets/img/posts/2026-12-03-ProxyShell/2026-12-04-20-32-26.png)

<br>

### 4. Tiêm mã đa giai đoạn & Đánh cắp thông tin xác thực (Process Injection & Credential Dumping)

Các mã độc tống tiền thường sử dụng kỹ thuật `process injection` để núp dưới bóng tiến trình hợp lệ của Windows, nhằm qua mặt AV/EDR. Để kiểm chứng điều này, mình check vội Sysmon `EventCode=8`

```text
index=* EventCode=8
| table _time SourceImage TargetImage
```

![](/assets/img/posts/2026-12-03-ProxyShell/2026-12-04-20-37-21.png)

Hệ thống ghi nhận một chuỗi hành vi tiêm mã đa giai đoạn (Multi-stage Process Injection) rất đáng ngờ:

1. Giai đoạn 1 – Ẩn mình dưới vỏ bọc của tiến trình hợp pháp:
	- Thời điểm: `2021-09-08 12:54:12`
	- Hành vi: Tiến trình `powershell.exe` thực hiện tạo một luồng thực thi từ xa vào tiến trình hợp pháp của hệ thống là `C:\Windows\System32\wbem\unsecapp.exe`
	- Nhận định: Thay vì tương tác trực tiếp với các tiến trình nhạy cảm từ `PowerShell` (vốn dễ bị các giải pháp EDR/AV chặn đứng), attacker đã tiêm mã độc hại vào unsecapp.exe nhằm mượn danh tiến trình đáng tin cậy để ẩn mình và làm bàn đạp trung gian

2. Giai đoạn 2 – Đánh cắp thông tin xác thực:
    - Thời gian: `2021-09-08 12:55:30`
	- Hành vi: Khoảng 1 phút sau khi bị tiêm mã, tiến trình `unsecapp.exe` tiếp tục thực hiện hành vi `CreateRemoteThread` nhắm thẳng vào tiến trình `C:\Windows\System32\lsass.exe`.
	- Nhận định: `lsass.exe` là tiến trình chịu trách nhiệm xác thực người dùng và lưu trữ thông tin đăng nhập (mật khẩu plaintext, NTLM hash, Kerberos tickets) trên bộ nhớ. Việc `unsecapp.exe` tạo luồng từ xa vào `lsass.exe` là dấu hiệu đặc trưng cho thấy mã độc bên trong `unsecapp.exe` đang thực hiện kỹ thuật OS Credential Dumping nhằm trích xuất thông tin tài khoản từ bộ nhớ hệ thống

<br>

### 5. Điều tra IIS Logs: Khai thác lỗ hổng ProxyShell & Web Shell (Initial Access)

Ngoài ra đề bài còn cung cấp thêm Exchange admin và các nhân viên gặp vấn đề khi họ cố gắng truy cập vào web của Exchange và Outlook. Nên mình cần kiểm tra thêm `IIS` log. Trước tiên mình kiểm tra xem có hành vi upload file lạ hoặc hành vi ghi file tùy ý nào không bằng query dưới đây:

```text
index=* sourcetype=iis cs_method=POST
| table _time cs_method cs_uri_stem
```

![](/assets/img/posts/2026-12-03-ProxyShell/2026-12-04-21-06-05.png)

Kiểm tra nhật ký truy cập máy chủ web (IIS Logs) trong khoảng thời gian từ `2021-09-08 12:51:36` đến `12:52:11` (ngay trước thời điểm xảy ra hành vi process injection trên hệ thống), ghi nhận chuỗi yêu cầu HTTP bất thường nhắm vào dịch vụ Microsoft Exchange:

1. Dấu hiệu khai thác chuỗi lỗ hổng ProxyShell:
	- Quan sát các trường `cs_uri_stem` với phương thức `POST` xuất hiện dày đặc các đường dẫn đặc trưng như `/Autodiscover/autodiscover.json`, `/mapi/emsmdb/` và `/ecp/DDI/DDIService.svc/GetList`.
	- Đây là các endpoint điển hình thường bị lạm dụng trong chuỗi lỗ hổng **ProxyShell** (CVE-2021-34473, CVE-2021-34523, CVE-2021-31207) trên Microsoft Exchange Server. Attacker lợi dụng cơ chế xác thực qua `Autodiscover` để leo thang đặc quyền và sử dụng tính năng xuất hộp thư (Mailbox Export) nhằm ghi tệp tin tùy ý xuống thư mục web của máy chủ
  
2. Phát hiện và tương tác với Web Shell:
	- Đường dẫn đáng ngờ: `/owa/auth/i3gfPctK1c2x.aspx`
	- Mốc thời gian ghi nhận: `12:51:36`, `12:51:41`, `12:51:50`
	- Nhận định: Tệp `i3gfPctK1c2x.aspx` có tên là một chuỗi ký tự ngẫu nhiên, nằm trong thư mục `/owa/auth/` (vốn chỉ chứa các tệp xác thực mặc định của Outlook Web Access). Việc kẻ tấn công liên tục gửi các yêu cầu POST tới tệp .aspx lạ này ngay sau các request khai thác cho thấy đây là một Web Shell vừa được tải lên thành công. Kẻ tấn công đang gửi các câu lệnh điều khiển từ xa thông qua giao thức HTTP POST để thực thi mã trên máy chủ.
  
3. Liên kết chuỗi tấn công:
	- `12:51:36 – 12:51:50`: Kẻ tấn công khai thác Exchange (ProxyShell) và gửi lệnh thực thi thông qua Web Shell `i3gfPctK1c2x.aspx`.
	- `12:54:12`: Tiến trình `w3wp.exe` (IIS Worker Process) sinh ra tiến trình `powershell.exe` từ lệnh của Web Shell, sau đó thực hiện tiêm mã vào `unsecapp.exe` và tiếp tục tiêm vào `lsass.exe` (12:55:30) để đánh cắp thông tin xác thực.

Vậy chốt lại bước này tìm ra được Web Shell là: `i3gfPctK1c2x.aspx`



<br>

### 6. Gỡ thuộc tính tệp & Dọn đường xóa dấu vết Web Shell (Indicator Removal)

![](/assets/img/posts/2026-12-03-ProxyShell/2026-12-04-21-46-41.png)

Tiếp tục truy vết các tiến trình thực thi trên hệ thống (Sysmon Event ID 1) tại thời điểm 2021-09-08 12:52:09 — ngay sau khi kẻ tấn công hoàn tất việc tương tác với Web Shell và thực thi các payload PowerShell (12:51:51 – 12:51:52) — hệ thống ghi nhận tiến trình cmd.exe gọi thực thi lệnh sau:

- CommandLine:
`attrib.exe -r \\\win-xnpkq2ws2q7.bellybear.local\C$\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\i3gfPctK1c2x.aspx`

- Kỹ thuật MITRE ATT&CK: File and Directory Permissions Modification (T1222.001) / Indicator Removal (T1070)
- Phân tích hành vi:
	- Công cụ hợp pháp của Windows là `attrib.exe` được sử dụng với tham số `-r` nhằm gỡ bỏ thuộc tính chỉ đọc (Read-only) của tệp Web Shell `i3gfPctK1c2x.aspx` nằm trong thư mục giao diện web của Exchange Server (...\owa\auth\).
	- Mục đích: Trong quá trình khai thác lỗ hổng ProxyShell, khi tệp tin được xuất ra từ hộp thư (Mailbox Export) hoặc được ghi xuống đĩa thông qua dịch vụ hệ thống, nó thường mang thuộc tính Read-only hoặc bị khóa quyền chỉnh sửa để tránh bị ghi đè. Kẻ tấn công thực hiện gỡ bỏ thuộc tính này nhằm chuẩn bị xóa bỏ tệp Web Shell (xóa dấu vết) sau khi đã thiết lập xong kênh kết nối bền vững (Cobalt Strike/PowerShell payload ở bước `12:51:51`), hoặc để chỉnh sửa/cập nhật nội dung của Web Shell mà không bị hệ điều hành từ chối truy cập.

<br>

## III. Tổng hợp chuỗi tấn công (Attack Timeline)

Để dễ hình dung toàn bộ bức tranh từ lúc kẻ tấn công xâm nhập cho đến khi kích hoạt mã độc tống tiền, mình tóm tắt lại diễn biến theo đúng trình tự thời gian như sau:

| Thời gian (UTC) | Giai đoạn (MITRE ATT&CK) | Hành vi & Bằng chứng (IOC) |
| :--- | :--- | :--- |
| `12:51:36 – 12:51:50` | **Initial Access & Execution** | Khai thác chuỗi lỗ hổng **ProxyShell** qua IIS (`/Autodiscover/autodiscover.json`, `/mapi/emsmdb/`), tải lên và thực thi lệnh qua Web Shell `/owa/auth/i3gfPctK1c2x.aspx`. |
| `12:51:51 – 12:51:52` | **Defense Evasion & C2** | `powershell.exe` chạy ẩn, tắt AMSI & Script Block Logging trên RAM rồi giải nén chuỗi Gzip để nạp Cobalt Strike stager. |
| `12:52:09` | **Indicator Removal** | Chạy `attrib.exe -r` gỡ thuộc tính Read-only của tệp `i3gfPctK1c2x.aspx` nhằm dọn đường xóa dấu vết Web Shell. |
| `12:54:12 – 12:55:30` | **Credential Access** | Tiêm mã đa giai đoạn (`CreateRemoteThread`): `powershell.exe` --> `unsecapp.exe` --> `lsass.exe` để dump thông tin xác thực. |
| `13:04:10 – 13:04:11` | **Persistence** | Thêm tài khoản backdoor `securityninja` vào nhóm `Administrators` và `Remote Desktop Users`. |
| `13:05:32 – 13:05:45` | **Impact** | Thả và chạy Conti ransomware giả danh `C:\Users\Administrator\Documents\cmd.exe` (MD5: `290C7DFB01E50CEA9E19DA81A781AF2C`), mã hóa hệ thống và rải `readme.txt`. |

## IV. Kết luận (Conclusion)

Qua quá trình truy vết trên Splunk, có thể xác định **nguyên nhân gốc rễ (Root Cause)** của sự cố xuất phát từ việc máy chủ Microsoft Exchange chưa được vá chuỗi lỗ hổng **ProxyShell** (CVE-2021-34473, CVE-2021-34523, CVE-2021-31207). Từ điểm xâm nhập này, kẻ tấn công chỉ mất chưa đầy **15 phút** để leo thang đặc quyền, chiếm quyền điều khiển tên miền và triển khai ransomware **Conti** trên toàn hệ thống.

**Bài học rút ra & Hướng khắc phục:**
* **Vá lỗ hổng kịp thời:** Cập nhật ngay các bản vá bảo mật mới nhất cho Microsoft Exchange Server và rà soát toàn bộ thư mục `\FrontEnd\HttpProxy\owa\auth\` để dọn sạch các tệp `.aspx` lạ.
* **Tăng cường giám sát hành vi (Detection Rules):** Thiết lập cảnh báo trên SIEM/EDR đối với các tiến trình shell (`cmd.exe`, `powershell.exe`) được sinh ra từ tiến trình máy chủ web `w3wp.exe`, cũng như các hành vi tiêm luồng từ xa (`Sysmon Event ID 8`) nhắm vào `lsass.exe`.
* **Cô lập & Khôi phục:** Vô hiệu hóa ngay tài khoản `securityninja`, chặn các IOC liên quan và tiến hành khôi phục dữ liệu từ bản sao lưu sạch (offline backup) sau khi đã làm sạch hoàn toàn máy chủ.






