# launch-check

**웹이나 앱을 다 만들었다면, 올리기 전에 한 번. 오류, 새어 나간 비밀 키, 흔한 보안 구멍을 쉬운 말로 알려주는 출시 전 점검.**

Claude Code에는 `/code-review`(오류 찾기)와 `/security-review`(보안 점검)가 이미 있습니다. 그런데 둘 다 "바뀐 부분"을 보는 도구입니다. 다 만들고 저장까지 끝낸 프로젝트에서 돌리면 볼 게 없다고 나오거나 일부만 봅니다. 그리고 결과가 개발자 말로 나옵니다.

launch-check는 프로젝트 **전체**를 한 번에 봅니다.

- **지금 배포된 코드인지:** 내 폴더가 GitHub보다 뒤처졌는지, 다른 작업 폴더나 다른 창이 지금 고치고 있는지, 올리면 바로 배포되는지 먼저 확인합니다.
- **오류:** 로그인·권한·결제처럼 위험한 부분부터 읽고, 어디까지 읽었는지 보고서에 적습니다.
- **비밀 키:** 코드에 적힌 API 키와 비밀번호, git에 올라간 `.env` 파일, 지웠지만 git 기록에 남은 비밀 파일을 찾습니다.
- **보안:** 다른 사람 데이터를 볼 수 있는 구멍, 남이 내 손님의 로그인을 막을 수 있는지, 숨기거나 지운 것이 계속 보이는지, SQL·명령어 주입, 누구나 읽고 쓰는 데이터베이스 규칙, 브라우저에 노출된 관리자 키, 켜져 있는 디버그 모드를 확인합니다.
- **라이브러리:** 알려진 취약점이 있는지 `npm audit`, `pip-audit`로 확인합니다.
- **실행 확인:** 빌드와 테스트가 통과하는지 봅니다. 데이터베이스가 없어서 조용히 건너뛴 테스트도 찾아서 알려줍니다.
- **실제 사이트:** 주소가 있으면 페이지가 열리는지, 로그인 없이 막히는지 읽기만 하는 요청으로 확인합니다.

결과는 쉬운 말로 **지금 꼭 고칠 것 / 출시 전에 고칠 것 / 나중에 해도 되는 것**으로 나눠서, 각각 무슨 일이 생길 수 있는지와 고치는 방법을 한 줄씩 알려줍니다. 고치는 건 내가 승인한 것만 합니다. 다른 창에서 그 프로젝트를 작업 중이면, 그 창에 붙여 넣을 지시문을 써 줍니다.

## 설치

Claude Code에서:

```
/plugin marketplace add findsoul84/launch-check
/plugin install launch-check@launch-check
```

플러그인 없이 쓰려면 `plugins/launch-check/skills/launch-check` 폴더를 `~/.claude/skills/`에 복사하세요.

## 사용

프로젝트 폴더에서 Claude에게 "출시 전에 점검해줘", "보안 괜찮은지 봐줘"라고 하거나 `/launch-check`를 입력하세요.

검사 스크립트만 직접 돌릴 수도 있습니다:

```bash
python3 scan.py 내프로젝트폴더          # 비밀 키, 비밀 파일, 라이브러리, 의심 코드 목록
python3 scan.py 내프로젝트폴더 --json
python3 scan.py 내프로젝트폴더 --fetch   # GitHub의 최신 상태를 받아 와서 비교
```

## 지키는 원칙

- 코드와 결과는 내 컴퓨터 밖으로 보내지 않습니다. 예외는 세 가지이고, 실행 전에 알려줍니다: 내 GitHub 저장소에서 최신 상태 받기(`git fetch`), 라이브러리 점검(패키지 이름과 버전을 npm 등에 보냄), 내 사이트에 읽기만 하는 요청.
- 비밀 키는 앞뒤 몇 글자만 보여줍니다.
- 승인 없이 고치지 않고, 커밋·푸시·배포는 요청할 때만 합니다.

## 한계

- 자주 나오는 실수를 잡는 **1차 점검**입니다. "안전하다"는 보증이 아닙니다. 결제나 민감한 개인정보를 다루는 서비스라면 전문가 보안 점검을 받으세요.
- 서버 설정과 호스팅 대시보드는 보지 않습니다. 실제 사이트는 읽기만 하고, 로그인하거나 공격을 시험하지 않습니다.
- 큰 프로젝트는 위험한 부분부터 읽고 나머지는 일부만 볼 수 있습니다. 어디까지 봤는지는 보고서에 적습니다.
- 의심 코드 목록은 패턴으로 찾은 후보입니다. Claude가 코드를 읽고 진짜 문제만 보고합니다.

---

## English

**Finished a web or app project? Check it once before it goes live: bugs, leaked secrets and common security holes, explained in plain words.**

Claude Code's built-in `/code-review` and `/security-review` review changes, so on a finished, committed project they may find nothing to review. launch-check first makes sure it is looking at the code that is live (not a folder behind the remote, not one another session is editing), reads the riskiest parts first and reports how much it covered, and adds what they do not run: secrets written in files and left in git history, secret files tracked by git, dependency audits, a build and test run that catches tests that silently skipped, and a read-only look at the live site. Results come back sorted into fix now, fix before launch and later, each with what could happen and how to fix it. Nothing is changed without your approval, and when another session is working on the project it writes paste-ready instructions for that session instead.

Install with `/plugin marketplace add findsoul84/launch-check` then `/plugin install launch-check@launch-check`, and ask Claude to "check my project before launch" or type `/launch-check`.

It is a first pass that catches common mistakes, not a professional security audit. Requires Python 3.8+ with no extra packages. MIT licensed.
