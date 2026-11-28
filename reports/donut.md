# Donut 랜섬웨어 분석 보고서

### **1. 개요 (Overview)**

---

#### **1.1 분석 배경**

Donut 랜섬웨어는 .NET 프레임워크 기반으로 제작된 오픈소스 계열 위협으로, 2018년경 처음 발견된 이후 다양한 변종이 학술 연구 및 교육용 리버싱 타겟으로 활용되어 왔다. Babuk과 달리 대칭키 암호화 방식인 AES-256을 주력으로 사용하며, 구현의 단순함에도 불구하고 강력한 데이터 점유 능력을 보여준다. 본 보고서는 해당 샘플의 내부 로직을 정밀 분석하여 암호화 결함을 규명하고 복구 방안을 제시한다.

---

#### **1.2 핵심 요약**

- **AES-256-CBC 기반 암호 체계**: .NET의 **RijndaelManaged** 클래스를 사용하여 256비트 대칭키 암호화를 수행한다.
- **체계적인 예외 처리 루틴**: **stop\_list\_files** 및 **stop\_list\_path** 리스트를 통해 시스템 운영에 필수적인 파일과 폴더를 보호함으로써 감염 후에도 시스템 가용성을 유지한다.
- **치명적 설계 결함**: 암호화 세션에 사용되는 초기화 벡터(IV)가 바이너리에 하드코딩되어 있으며, 세션 키가 전역 메모리에 평문으로 노출된다.
- **완전 복구 가능성**: 메모리 포렌식을 통해 추출된 세션 키와 하드코딩된 IV를 결합하여 암호화된 파일의 100% 자동 복구가 가능하다.

### **2. 식별 정보 (Identification)**

---

- **Malware Family**: Donut Ransomware (aka Donut/Lulu)
- **Filetype**: PE32 (.NET Executable / C#)
- **Hash (MD5)**: e10713a4a5f635767dcd54d609bed977
- **Hash (SHA256)**: 2f40011df85d75556816ac944d805b6313da44c73c80778af62be5727c005811
- **Extension**: .donut (기본값)
- **Ransom Note**: How To Restore Your Files.txt

### **3. 분석 환경 및 도구 (Tools)**

---

|  |  |  |
| --- | --- | --- |
| **구분** | **도구명 (Tool)** | **용도 (Purpose)** |
| 정적 분석 | dnSpy / ILSpy | .NET 바이너리 디컴파일 및 소스코드 분석 |
| 동적 분석 | x64dbg / HxD | 메모리 덤프 분석 및 세션 키 추출 |
| 네트워크 분석 | Wireshark | C&C 서버 통신 데이터 패킷 분석 |

### **4. 암호화 기술 분석 (Technical Analysis)**

---

#### **4.1 초기화 및 스텔스 루틴**

Donut 랜섬웨어는 실행 초기 단계에서 사용자와 보안 솔루션의 탐지를 회피하기 위해 정교한 은닉 기법을 사용한다.

- **프로세스 은닉:** **Form1** 생성자에서 *base.Hide()* 및 *ShowInTaskbar = false*를 호출하여 UI 창과 작업표시줄 아이콘을 완전히 제거한다. 또한 *FormBorderStyle.None*과 *WindowState.Minimized* 설정을 통해 백그라운드에서 스텔스(Stealth) 모드로 동작한다.
- **페이로드 드롭 (Dropper):** **writeLanding()** 함수는 내부 변수 **landingStr**에 Base64 형태로 인코딩되어 있던 악성 페이로드를 디코딩하여 *C:\\Users\\[User]\\AppData\\Local\\Temp\\* 경로에 실행 파일(.exe) 형태로 생성한다.
- **지속성 확보 (Persistence):** **SetStartUp()** 함수는 윈도우 레지스트리 시작 프로그램 키(*HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run*)에 생성된 페이로드를 등록하여, 시스템 재부팅 후에도 랜섬노트 노출 및 악성 행위가 지속되도록 설계되었다.

---

#### **4.2 암호화 범위 설정 및 예외 처리**

무분별한 암호화로 인해 시스템 부팅이 불가능해지는 상황을 방지하고, 공격 효율성을 극대화하기 위한 필터링 로직을 수행한다.

- **시스템 가용성 유지 (*checkStopList*):** 윈도우 운영체제 유지에 필수적인 파일(*boot.ini*, *ntuser.dat* 등)과 시스템 폴더(*\\Windows*, *\\Program Files* 등)를 암호화 대상에서 제외한다. 이는 피해자가 랜섬노트를 확인하고 결제 과정을 진행할 수 있는 환경을 보장하기 위함이다.
- **타겟 확장자 선별:** 사용자 데이터 중 가치가 높은 문서, 사진, 동영상, 압축 파일 확장자(**extensions\_target**)만을 정밀 타격하여 암호화한다.
- **재귀적 멀티스레드 탐색:** **cryptDrive()** 함수는 모든 드라이브를 재귀적으로 탐색하며, 각 파일에 대해 별도의 스레드(**cryptFileThread**)를 할당하여 암호화 속도를 극대화한다.

---

#### **4.3 키 관리 및 C2 통신**

공격자는 각 피해자별 고유 키를 생성하고 이를 외부 서버로 유출하여 데이터 점유권을 확보한다.

- **세션 키 생성:** **GenerateCoupon()** 유틸리티는 **Guid.NewGuid()**를 시드(Seed)로 활용해 32자리의 무작위 문자열을 생성한다. 이는 피해자 식별 ID(*donut\_id*)와 AES-256 세션 키(*donut\_key*)로 사용된다.
- **C2 정보 유출:** **insertData()** 함수는 HTTP POST 방식을 사용하여 해커의 서버(*http://88.99.48.80/donut/client.php*)로 **pc\_id**, **pc\_key**, **win\_ver**를 전송한다.
- **통신 안정성:** 네트워크 장애에 대비하여 1초 간격으로 최대 10회 전송을 재시도하는 로직을 갖추고 있으며, 메인 루틴의 지연을 방지하기 위해 별도의 백그라운드 스레드에서 실행된다.

---

#### **4.4 암호화 메커니즘**

본 샘플은 현대 표준 암호화 알고리즘을 사용하여 파일 데이터를 변조한다.

- **알고리즘 사양:** **.NET**의 **RijndaelManaged** 클래스를 통해 **AES-256-CBC** 모드를 구현한다. (Key: 256-bit, Block: 128-bit)
- **키 세팅 및 확장:** **setKey()** 함수는 유출된 세션 키 문자열을 러시아권 인코딩(**1251**)으로 바이트화하여 실제 암호화 엔진에 주입한다.
- **IV(초기화 벡터) 하드코딩:** CBC 모드 운영에 필요한 IV 값이 코드 내에 고정 배열(**y1**)로 정의되어 있으며, 이는 암호학적 관점에서 동일한 키 사용 시 패턴 추론이 가능해지는 설계 결함으로 작용한다.

---

#### **4.5 암호화 실행 및 파기**

최종적으로 파일의 내용을 변조하고 원본을 복구 불가능하게 만드는 단계이다.

- **블록 단위 처리 (enCrytp):** 파일을 16바이트(128비트) 블록 단위로 순차적으로 읽어 **CryptoStream**을 통해 암호화한다.
- **원본 파기:** 암호화가 완료되어 **.donut** 확장자의 파일이 생성되면, **File.Delete()**를 호출하여 원본 파일을 즉시 삭제한다.
- **패딩 기록:** 암호화된 파일의 마지막 1바이트에 블록 정렬을 위한 패딩 길이를 기록하여, 추후 해커가 복구 툴을 제공할 때 원본 파일 크기를 복원할 수 있도록 설계되었다.

---

#### **4.6 정적 분석 (dnSpy)**

- **Main** 함수
  - **EnableVisualStyles():** 프로그램의 UI 디자인을 최신 Windows 스타일(XP 이상부터 적용된 테마)로 활성화
  - **SetCompatibleTextRenderingDefault():** 텍스트 렌더링 방식으로 GDI 사용
  - **Run(new Form1()):** Form1 인스턴스 생성

![Donut 랜섬웨어 분석 보고서 image 1](../assets/donut/image-001.png)

- **Form1** 객체

![Donut 랜섬웨어 분석 보고서 image 2](../assets/donut/image-002.png)

- **InitializeComponent():** Layout 설정 및 재배치
  - **base.SuspendLayout() & ResumeLayout(false):** 컨트롤들이 배치되는 동안 화면이 깜빡거리거나 레이아웃이 매번 다시 계산되는 것을 방지하기 위해 일시적으로 레이아웃 로직을 멈췄다가 마지막에 다시 가동
  - **base.FormBorderStyle = FormBorderStyle.None:** 창의 테두리(제목 표시줄, 최소화/최대화/닫기 버튼 등)를 제거
  - **base.WindowState = FormWindowState.Minimized:** 프로그램이 실행될 때, 최소화된 상태로 시작
  - **base.StartPosition = FormStartPosition.CenterScreen:** 창이 나타날 때 모니터의 정중앙에 위치
  - **base.ClientSize = new Size(168, 162):** 창의 내부 크기를 가로 168, 세로 162 픽셀로 아주 작게 설정

![Donut 랜섬웨어 분석 보고서 image 3](../assets/donut/image-003.png)

- **Hide():** 현재 창(Form)이나 컨트롤을 화면에서 보이지 않게 숨김

![Donut 랜섬웨어 분석 보고서 image 4](../assets/donut/image-004.png)

- **작업표시줄에서 숨기기**

![Donut 랜섬웨어 분석 보고서 image 5](../assets/donut/image-005.png)

- **cryptInit():** Rijndael(AES) 대칭 함수 개체 생성
  - **KeySize** = 256 → AES-256
  - **BlockSize** = 128 → 블록 암호의 블록 크기가 128bit
  - **Padding** = PaddingMode.None → 블록에 맞지 않는 데이터는 패딩하지 않음
  - **Mode** = CipherMode.CBC → AES-256-CBC

![Donut 랜섬웨어 분석 보고서 image 6](../assets/donut/image-006.png)

- **LiveFileSysEncrypt():** Key 생성, File 암호화, RansomNote 생성하는 함수

![Donut 랜섬웨어 분석 보고서 image 7](../assets/donut/image-007.png)

- **GetDriveLetters():** 사용자 PC 내 드라이브 탐색
  - **DriveInfo.GetDrives():** 현재 컴퓨터에 인식된 모든 드라이브(C, D, USB, CD-ROM 등)의 정보를 배열로 가져온다.
  - **if (driveInfo.DriveType == DriveType.Fixed):** 드라이브 타입이 '**Fixed(고정식)**' (HDD/SDD)인 것만 골라낸다.
  - **drives.Add(driveInfo.RootDirectory.FullName):** 해당 드라이브의 최상위 경로(예: **C:\**)를 리스트에 담는다.

![Donut 랜섬웨어 분석 보고서 image 8](../assets/donut/image-008.png)

- **NewGuid():** ole32.dll을 사용해서 **GUID 생성**
- **GetHashCode():** 메모리 내부 참조 기반의 유일 식별 숫자를 생성(**Hash**)

![Donut 랜섬웨어 분석 보고서 image 9](../assets/donut/image-009.png)

- **GenerateCoupon():** 32byte 문자열 반환 → **.donut\_key**와 .**donut\_id**에 저장됨 (length=32, seed=GUID를 이용해 생성한 Hash 값)
  - **Random random = new Random(seed):** 전달 받은 seed 값을 기반으로 난수 생성기를 초기화한다.
    - 중요: 동일한 seed 값을 넣으면 항상 똑같은 문자열이 생성된다. 이는 예측 가능한 결과를 만들 수 있다.
  - **string text = "0123...xyz":** 문자열 목록 생성 (**0-9/A-Z/a-z**)
  - **StringBuilder stringBuilder = new StringBuilder(length):** StringBuilder를 사용하여 문자열을 합친다. -> 32비트만큼 공간 확보
  - **for 루프와 random.Next(...):** text.length(62)만큼 반복하면서, 문자열에서 무작위로 하나를 뽑아가며 문자열을 완성한다.

![Donut 랜섬웨어 분석 보고서 image 10](../assets/donut/image-010.png)

- **landingPath:** 윈도우의 임시 폴더(Temp) 경로를 활용하여 프로그램 실행 중에 자신이 사용할 **실행 파일(.exe)**의 경로를 생성

![Donut 랜섬웨어 분석 보고서 image 11](../assets/donut/image-011.png)
![Donut 랜섬웨어 분석 보고서 image 12](../assets/donut/image-012.png)

- **string4:** 랜섬웨어(Donut)의 결제 안내 문구를 생성(donut\_id + **비트코인 지갑 주소**)

![Donut 랜섬웨어 분석 보고서 image 13](../assets/donut/image-013.png)
![Donut 랜섬웨어 분석 보고서 image 14](../assets/donut/image-014.png)

- **decryptLandingStr:** 랜섬노트의 협박 문구 전체를 담고 있는 문자열 변수

![Donut 랜섬웨어 분석 보고서 image 15](../assets/donut/image-015.png)
![Donut 랜섬웨어 분석 보고서 image 16](../assets/donut/image-016.png)

```
Hi. All your files have been ENCRYPTED by DONUT Ransomware. Do you want to restore your files? 
Your should buy DonutDecryptor. Current Price $100. For payment your need cryptocurrency BitCoin. 
Write to our email - donutmmm @[suspicious link removed] ... Your Uniq ID is: [파일명] BitCoin 
wallet is: 1MVB7wbe...
```

- **writeLanding(): ‘Dropper’** 기능 구현
  - **byte[] bytes = Convert.FromBase64String(Form1.landingStr):** 실행파일(.exe)의 원본 데이터를 **Base64로 인코딩**(코드 내부에 파일을 숨김)
  - **File.WriteAllBytes(Form1.landingPath, bytes):** 다시 바이너리(byte[]) 데이터로 변환하여 임시 폴더(Temp) 경로에 파일로 직접 씀(**Drop**)

![Donut 랜섬웨어 분석 보고서 image 17](../assets/donut/image-017.png)

- **SetStartup():** Windows 실행 시, donut.exe가 **자동 실행**되도록 **Registry에 등록**
  - **Registry.CurrentUser.OpenSubKey("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", true).SetValue("donut.exe", path):** 현재 윈도우 사용자의 설정 저장소(레지스트리)에 접근하여 윈도우가 시작될 때 자동으로 실행할 프로그램 목록이 담긴 경로(Run 키)를 열고, donut.exe라는 이름으로 앞서 writeLanding()을 통해 생성했던 악성 파일의 경로(landingPath)를 등록한다.

![Donut 랜섬웨어 분석 보고서 image 18](../assets/donut/image-018.png)

- **sendInfoThread():** 감염된 PC의 정보와 암호화 키를 해커의 서버(C&C 서버)로 전송하는 통신 함수
  - **Environment.OSVersion:** 현재 감염된 PC의 윈도우 버전 정보를 가져온다. (예: Windows 10, 11 등)
  - **Form1.insertData(...):** 미리 생성한 **고유 ID(donut\_id)**, 파일을 암호화하는 데 사용된 **복구 키(donut\_key)**, 그리고 **OS 버전**을 서버에 저장한다.
  - **while (num < 10 && ... != "ok"):** 전송에 실패할 경우를 대비한 **재시도 로직**
    - 서버로부터 "ok"라는 응답을 받을 때까지 최대 10번 전송을 시도한다.
    - **Thread.Sleep(1000)**을 통해 1초 간격으로 재시도하여 서버 부하나 네트워크 불안정에 대응한다.

![Donut 랜섬웨어 분석 보고서 image 19](../assets/donut/image-019.png)
![Donut 랜섬웨어 분석 보고서 image 20](../assets/donut/image-020.png)

- **insertData():** 외부 서버(C&C 서버)로 피해자의 개인 정보를 전송하는 통신 로직
  - **string address = "<http://88.99.48.80/donut/client.php>":**
    - 데이터가 전송되는 목적지. **88.99.48.80**은 독일 호스팅 업체(Hetzner) 대역으로 알려져 있으며, 과거 Donut 랜섬웨어가 실제로 사용했던 서버 주소이다.
  - **WebClient.UploadValues(...):**
    - HTTP POST 방식을 사용하여 웹 양식(Form) 데이터를 제출하는 방식으로 정보를 보낸다.
- **전송되는 데이터:**

1. **pc\_id:** 피해자 식별 번호
2. **pc\_key:** **파일을 암호화한 해독 키**
3. **win\_ver:** 감염된 PC의 운영체제 버전

- **if (array.Length == 2):** 서버에서 응답을 받았을 때 데이터 길이가 2글자("ok")라면 성공으로 간주하고 **Exception("ok")**를 반환한다.

![Donut 랜섬웨어 분석 보고서 image 21](../assets/donut/image-021.png)

- **setKey():** 암호화에 사용할 키를 설정하는 로직
  - **Encoding.GetEncoding(1251):**
    - **1251**은 **Cyrillic(키릴 자문/러시아어 등)** 인코딩 코드 페이지이다. 랜섬웨어 프로그램 제작자가 러시아권 언어 환경을 염두에 두었거나, 해당 환경에서 코드를 작성했음을 암시하는 흔적이다.
  - **Form1.rijndaelAlg:**
    - **Rijndael(라인달)** 알고리즘은 현재 표준 암호화 방식인 **AES**의 원형이다.
  - **int num = Form1.rijndaelAlg.KeySize / 8:**
    - AES 키 크기(보통 128비트 또는 256비트)를 바이트 단위로 계산한다. (256비트라면 32바이트)
  - **for (int i = 0; i < num; i++) { Form1.x1[i] = (byte)key[i % key.Length]; }:** (Key Expansion)
    - 만약 입력받은 **key** 문자열이 필요한 바이트 길이보다 짧을 경우, 문자열을 반복해서 채우는 방식으로 암호화 키 바이트 배열(**x1**)을 완성한다.
  - **Form1.rijndaelAlg.Key = Form1.x1:**
    - AES-256-CBC의 세션 키로 설정된다.

![Donut 랜섬웨어 분석 보고서 image 22](../assets/donut/image-022.png)
![Donut 랜섬웨어 분석 보고서 image 23](../assets/donut/image-023.png)

- **cryptDrive():** 실제 파일을 찾아다니며 암호화를 수행하는 재귀 탐색 알고리즘
  - **재귀적 폴더 탐색 (Recursive Scan):**
    - 함수 마지막 부분에서 **Directory.GetDirectories(path)**를 통해 하위 폴더 목록을 가져온 뒤, 다시 자기 자신(**cryptDrive**)을 호출한다.
  - **파일 선별 및 암호화 실행:**
    - **Form1.extensions\_target:** 해커가 지정한 특정 확장자(예: .jpg, .doc, .pdf 등 중요 데이터)만 골라낸다.
    - **new Thread(...Form1.cryptFileThread).Start(files[i]):** 파일을 하나씩 암호화하면 시간이 오래 걸리므로, **멀티 스레딩**을 사용하여 여러 파일을 동시에 매우 빠르게 암호화한다.
  - **화이트리스트 체크 (checkStopList):**
    - 윈도우 시스템 운영에 필수적인 폴더(예: C:\Windows)나 이미 암호화된 폴더는 건드리지 않도록 필터링한다. 시스템이 완전히 망가져서 부팅조치 안 되면 사용자가 비트코인을 결제할 수 없기 때문이다.
  - **랜섬노트 생성:**
    - **File.WriteAllText(..., "decrypt.txt"):** 암호화가 진행된 폴더마다 이전에 생성한 **decryptLandingStr**(비트코인 요구 문구) 내용을 담은 **decrypt.txt** 파일을 생성한다.

![Donut 랜섬웨어 분석 보고서 image 24](../assets/donut/image-024.png)
![Donut 랜섬웨어 분석 보고서 image 25](../assets/donut/image-025.png)

- **checkStopList()**: 암호화 대상에서 제외할 파일이나 폴더를 걸러내는 '화이트리스트(Whitelist) 검사' 함수
  - **Form1.stop\_list\_files**:
    - 암호화하면 안 되는 특정 파일 이름들의 목록 (예: *ntldr*, *bootmgr*, *pagefile.sys* 등)
  - **Form1.stop\_list\_path**:
    - 암호화에서 제외할 폴더 경로 목록 (예: *C:\\Windows*, *C:\\Program Files*, *AppData* 등)

![Donut 랜섬웨어 분석 보고서 image 26](../assets/donut/image-026.png)
![Donut 랜섬웨어 분석 보고서 image 27](../assets/donut/image-027.png)

- **extensions\_target**: 암호화 대상 확장자 목록

![Donut 랜섬웨어 분석 보고서 image 28](../assets/donut/image-028.png)

- **cryptFileThread()**: 개별 파일을 암호화하고, 원본을 삭제

![Donut 랜섬웨어 분석 보고서 image 29](../assets/donut/image-029.png)

- **enCrytp()**: AES(Rijndael) 알고리즘을 사용한 파일 입출력 스트림 암호화 과정
  - **BinaryWriter & BinaryReader**: 파일을 텍스트가 아닌 바이너리(0과 1의 데이터) 단위로 정밀하게 읽고 쓰기 위해 사용한다. 원본 파일(**sourceFName**)을 읽어서 암호화된 파일(**outFName**)을 생성한다.
  - **rijndaelAlg.Key & IV**: 앞서 setKey에서 설정한 암호화 키(**x1**)와 초기화 벡터(**y1**)를 알고리즘에 적용한다. IV(Initial Vector)는 같은 키를 쓰더라도 암호문이 매번 다르게 나오도록 하여 보안성을 높이는 요소이다.
  - **CryptoStream**: C#에서 제공하는 암호화 스트림이다. 데이터가 이 스트림을 통과하면 자동으로 설정된 알고리즘(Rijndael)에 의해 암호화된다.
  - **while 루프와 blockSize**: 파일 전체를 한꺼번에 읽으면 메모리가 부족할 수 있으므로, 파일을 일정한 크기(**blockSize**)씩 쪼개서 읽고 암호화한다.
  - **binaryWriter.Write(Convert.ToByte(Form1.blockSize - num))**: 파일의 마지막 부분에서 블록 크기가 딱 맞지 않을 때 발생하는 여백(Padding) 정보를 파일 끝에 기록한다. 나중에 복구할 때 이 정보를 알아야 원본 크기로 되돌릴 수 있기 때문이다.

![Donut 랜섬웨어 분석 보고서 image 30](../assets/donut/image-030.png)

### **5. 메모리 덤프 분석 과정 (WinDbg)**

---

Donut 랜섬웨어 탐지 시, 메모리 덤프 파일을 분석하면 **암호화 키**와 **초기화 벡터(IV)** 값을 얻을 수 있다.

#### **5.1 분석 환경 설정**

- **심볼 경로 설정 및 로드**: 디버깅에 필요한 심볼 파일을 다운로드하도록 설정한다.
  - .sympath srv\*c:\\symbols\*<https://msdl.microsoft.com/download/symbols>
  - .reload /f
- **프로세스 환경 확인**: 프로세스의 아키텍처와 로드된 모듈을 확인하여 .NET 런타임 버전을 식별한다.
  - !peb
- **.NET 디버깅 확장 로드**: 식별된 .NET Framework 2.0 버전에 맞는 SOS 확장 파일을 로드한다.
  - .load C:\\Windows\\Microsoft.NET\\Framework64\\v2.0.50727\\sos.dll

---

#### **5.2 암호화 키(Key) 추출**

- **암호화 객체 검색**: 힙 메모리에서 *Rijndael* 암호화 객체의 타입 정보(Method Table)를 찾는다.
  - !dumpheap -stat -type Rijndael

![Donut 랜섬웨어 분석 보고서 image 31](../assets/donut/image-031.png)

- **객체 인스턴스 주소 확인:** 위에서 찾은 Method Table 주소를 이용해 실제 객체의 메모리 주소를 찾는다.
  - !dumpheap -mt <RijndaelManaged의\_MT\_주소>

![Donut 랜섬웨어 분석 보고서 image 32](../assets/donut/image-032.png)

- **객체 내부 필드 확인**: 객체 주소를 이용해 내부 멤버 변수를 확인하고, 키 배열을 가리키는 *KeyValue* 필드의 주소를 찾는다.
  - !do <RijndaelManaged의\_객체\_주소>

![Donut 랜섬웨어 분석 보고서 image 33](../assets/donut/image-033.png)

- **키 데이터 덤프**: *KeyValue*가 가리키는 주소의 메모리를 32바이트만큼 덤프하여 최종 키를 확인한다.
  - db <KeyValue\_배열의\_주소> L20

![Donut 랜섬웨어 분석 보고서 image 34](../assets/donut/image-034.png)

---

#### **5.3 초기화 벡터(IV) 추출 및 교차 검증**

- **메인 객체 검색**: 랜섬웨어의 메인 *Form1* 객체의 타입 정보(Method Table)를 찾는다.
  - !dumpheap -stat -type lulu\_cry.Form1

![Donut 랜섬웨어 분석 보고서 image 35](../assets/donut/image-035.png)

- **메인 객체 인스턴스 주소 확인**: 위에서 찾은 Method Table 주소를 이용해 *Form1* 객체의 실제 메모리 주소를 찾는다.
  - !dumpheap -mt <Form1의\_MT\_주소>

![Donut 랜섬웨어 분석 보고서 image 36](../assets/donut/image-036.png)

- **객체 내부 필드 확인**: *Form1* 객체 내부를 확인하여 IV인 *y1* 변수와 키인 *donut\_key* 변수의 주소를 찾는다.
  - !do <Form1의\_객체\_주소>

![Donut 랜섬웨어 분석 보고서 image 37](../assets/donut/image-037.png)
![Donut 랜섬웨어 분석 보고서 image 38](../assets/donut/image-038.png)

- **IV 데이터 덤프**: *y1*이 가리키는 주소의 메모리를 16바이트만큼 덤프하여 최종 IV를 확인한다.
  - db <y1\_배열의\_주소> L10

![Donut 랜섬웨어 분석 보고서 image 39](../assets/donut/image-039.png)

- **키 교차 검증**: *donut\_key* 문자열 객체의 주소를 이용해 실제 문자열 값을 확인하여 이전에 찾은 키와 일치하는지 검증한다.
  - !do <donut\_key\_문자열\_객체\_주소>

![Donut 랜섬웨어 분석 보고서 image 40](../assets/donut/image-040.png)

### **6. 복호화 기술 분석 (Decryption Strategy)**

---

Donut 랜섬웨어는 암호화 핵심 요소를 노출하는 치명적 설계 결함을 가지고 있어, 해커의 도움 없이 데이터를 완전 복구할 수 있습니다.

#### **6.1 복구 키 및 IV 확보 (Data Acquisition)**

- **메모리 내 세션 키 추출**: 동적 분석 결과, 메모리 영역 내 *&pc\_key=* 접미사 뒤에 평문 상태로 존재하는 **32바이트 세션 키**를 식별하였다.

![Donut 랜섬웨어 분석 보고서 image 41](../assets/donut/image-041.png)

- **하드코딩된 IV 식별**: 바이너리 내에 고정된 초기화 벡터(IV) 배열 *y1*을 확인하였다.

![Donut 랜섬웨어 분석 보고서 image 42](../assets/donut/image-042.png)

---

#### **6.2 복호화 알고리즘 및 복구 로직 (Decryption Logic)**

본 샘플은 AES-256-CBC 모드를 사용하며, 표준 복호화 로직에 따라 평문을 산출합니다.

![Donut 랜섬웨어 분석 보고서 image 43](../assets/donut/image-043.png)

1. **데이터 구조 해석**: 파일 최하단 1바이트에서 패딩 길이(*padding\_length*)를 읽고, 이를 제외한 데이터를 암호문(*ciphertext*)으로 분류합니다.
2. **복호화 수행**: 확보된 세션 키(*K*)와 고정 IV를 적용하여 블록 단위 복호화를 진행합니다.
3. **커스텀 패딩 제거**: 복호화된 데이터에서 *padding\_length*만큼의 바이트를 절삭하여 최종 평문을 완성합니다.

---

#### **6.3 핵심 복구 코드**

```
# 1. 파일 읽기 및 패딩 정보 추출
padding_length = encrypted_data[-1]
ciphertext = encrypted_data[:-1]

# 2. 복호화 엔진 초기화 (확보된 키와 하드코딩 IV 사용)
iv = b'\xE1\xC9\x17\x90\x34\x43\xB2\x2D\x3B\x1F\x71\x84\x67\x31\x7D\x92'
cipher = AES.new(SECRET_KEY, AES.MODE_CBC, iv=iv)

# 3. 데이터 복호화 및 패딩 절삭
decrypted_data = cipher.decrypt(ciphertext)
plaintext = decrypted_data[:-padding_length] if padding_length > 0 else decrypted_data
```

### **7. 요약 및 결론 (Conclusion)**

---

본 분석을 통해 확인된 **Donut 랜섬웨어**는 AES-256-CBC라는 표준화된 강력한 암호 알고리즘을 채택하여 데이터 점유 능력을 확보하였으나, 구현 과정에서 다음과 같은 결정적인 보안 결함이 발견되었다.

1. **초기화 벡터(IV)의 정적 운용:** CBC 모드의 핵심인 IV를 소스코드 내에 하드코딩함으로써, 동일한 키 사용 시 암호문 패턴이 노출될 위험을 자초하였다.
2. **메모리 내 키 노출:** 암호화 세션 키를 생성한 직후 전역 변수 및 메모리 상에 평문(Plaintext) 문자열 형태로 상주시켜, 물리 메모리 포렌식에 매우 취약한 구조를 보인다.
3. **결론:** 이러한 설계적 허점은 감염 직후 신속한 **메모리 덤프 확보**와 **바이너리 역공학**을 통해 공격자와의 접촉이나 금전적 대가 없이도 암호화된 데이터를 100% 복구할 수 있는 가능성을 시사한다. 단순하지만 체계적인 공격 흐름을 가진 만큼, 대응 주체의 초기 대응 속도가 피해 복구의 핵심이라 판단된다.

![Donut 랜섬웨어 분석 보고서 image 44](../assets/donut/image-044.svg)

[그림] Donut 랜섬웨어 동작 흐름도 (Flowchart)

### **8. 대응 및 예방 가이드 (Mitigation)**

---

#### **8.1 사고 발생 시 긴급 대응**

- **휘발성 데이터 보존:** 감염 인지 즉시 시스템 전원을 차단하지 말고, DumpIt 또는 FTK Imager 등의 도구를 활용하여 **전체 물리 메모리(RAM) 덤프**를 생성해야 한다. 세션 키가 메모리에서 소멸되기 전 확보하는 것이 최우선이다.
- **네트워크 격리:** 외부 C2 서버(88.99.48.80)로의 키 유출을 차단하기 위해 즉시 네트워크 랜선을 분리하거나 방화벽에서 해당 IP와의 통신을 차단해야 한다.

---

#### **8.2 장기적 예방 대책**

- **시나리오 기반 차단:** 윈도우 임시 폴더(%Temp%) 내에서 실행되는 비인가 **.exe** 파일에 대한 실행 방지 정책(AppLocker 등)을 수립한다.
- **레지스트리 모니터링:** *HKCU\\...\\Run* 키와 같은 주요 시작 프로그램 경로에 대한 임의적인 변경이나 쓰기 시도를 실시간으로 탐지하는 EDR 솔루션을 도입한다.
- **백업 아키텍처 강화:** 랜섬웨어가 접근할 수 없는 오프라인 백업(Offline Backup) 또는 불변성 스토리지(Immutable Storage)를 운용하여 데이터 복구 복원력을 확보한다.

#### **부록: 침해 지표 (Appendix: IOC)**

|  |  |
| --- | --- |
| **유형 (Type)** | **값 (Value / Indicator)** |
| 파일명 | Donut\_Ransomware.exe (변종에 따라 상이) |
| MD5 | e10713a4a5f635767dcd54d609bed977 |
| SHA-256 | 2f40011df85d75556816ac944d805b6313da44c73c80778af62be5727c005811 |
| 확장자 | .donut (암호화 완료 후 부여) |
| 랜섬노트 | decrypt.txt (각 폴더 생성) |
