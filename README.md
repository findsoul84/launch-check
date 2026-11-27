# launch-check

**웹이나 앱을 다 만들었다면, 올리기 전에 한 번. 오류, 새어 나간 비밀 키, 흔한 보안 구멍을 쉬운 말로 알려주는 출시 전 점검.**

Claude Code에는 `/code-review`(오류 찾기)와 `/security-review`(보안 점검)가 이미 있습니다. 그런데 둘 다 기본으로는 "방금 바꾼 부분"만 봅니다. 다 만들고 저장까지 끝낸 프로젝트에서 돌리면 볼 게 없다고 나오거나 일부만 봅니다. 그리고 결과가 개발자 말로 나옵니다.

launch-check는 프로젝트 **전체**를 한 번에 봅니다.

- **오류:** `/code-review`를 프로젝트 전체에 돌립니다.
- **비밀 키:** 코드에 적힌 API 키와 비밀번호, git에 올라간 `.env` 파일, 지웠지만 git 기록에 남은 비밀 파일을 찾습니다.
- **보안:** 다른 사람 데이터를 볼 수 있는 구멍, SQL·명령어 주입, 누구나 읽고 쓰는 데이터베이스 규칙, 브라우저에 노출된 관리자 키, 켜져 있는 디버그 모드를 확인합니다.
- **라이브러리:** 알려진 취약점이 있는지 `npm audit`, `pip-audit`로 확인합니다.
- **실행 확인:** 빌드와 테스트가 통과하는지 봅니다.

결과는 쉬운 말로 **지금 꼭 고칠 것 / 출시 전에 고칠 것 / 나중에 해도 되는 것**으로 나눠서, 각각 무슨 일이 생길 수 있는지와 고치는 방법을 한 줄씩 알려줍니다. 고치는 건 내가 승인한 것만 합니다.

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
```

## 지키는 원칙

- 코드와 결과는 내 컴퓨터 밖으로 보내지 않습니다. 예외는 라이브러리 점검 명령 하나로, 패키지 이름과 버전을 해당 저장소(npm 등)에 보냅니다. 실행 전에 알려줍니다.
- 비밀 키는 앞뒤 몇 글자만 보여줍니다.
- 승인 없이 고치지 않고, 커밋·푸시·배포는 요청할 때만 합니다.

## 한계

- 자주 나오는 실수를 잡는 **1차 점검**입니다. "안전하다"는 보증이 아닙니다. 결제나 민감한 개인정보를 다루는 서비스라면 전문가 보안 점검을 받으세요.
- 서버 설정, 호스팅 대시보드, 실제 운영 중인 사이트는 보지 않습니다. 코드 폴더만 봅니다.
- 의심 코드 목록은 패턴으로 찾은 후보입니다. Claude가 코드를 읽고 진짜 문제만 보고합니다.

---

## English

**Finished a web or app project? Check it once before it goes live: bugs, leaked secrets and common security holes, explained in plain words.**

Claude Code's built-in `/code-review` and `/security-review` look at your latest changes by default, so on a finished, committed project they may find nothing to review. launch-check points the review at the whole project and adds what they do not run: secrets written in files and left in git history, secret files tracked by git, dependency audits, and a build and test run. Results come back sorted into fix now, fix before launch and later, each with what could happen and how to fix it, and nothing is changed without your approval.

Install with `/plugin marketplace add findsoul84/launch-check` then `/plugin install launch-check@launch-check`, and ask Claude to "check my project before launch" or type `/launch-check`.

It is a first pass that catches common mistakes, not a professional security audit. Requires Python 3.8+ with no extra packages. MIT licensed.
