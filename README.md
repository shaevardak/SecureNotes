# SecureNotes: №11 зертханалық жұмыс, қауіпсіздік шараларын енгізу

Go (тек стандартты кітапхана, сыртқы тәуелділіксіз) жазылған жеке жазбалар REST API.
Пайдаланушы тіркеледі, кіреді және өз жазбаларын сақтайды. Жазбалар қоймада шифрланып жатады.

## Лаб пункттері мен код

| Пункт | Қауіпсіздік шарасы | Файл |
|---|---|---|
| 1 | Қауіп-қатерлерді талдау (төмендегі кесте) | README |
| 2 | Аутентификация: PBKDF2-SHA256 хэш, JWT (HS256), бір түрлі қате хабары | `internal/security/password.go`, `jwt.go`, `internal/server/server.go` |
| 3 | Енгізу валидациясы: email, пароль, ұзындық, басқару таңбалары, белгісіз JSON өрістері, дене өлшемі | `internal/validate`, `internal/server/helpers.go` |
| 4 | Авторизация: `requireAuth` middleware, жазбаларға иесінің ғана қолжетімділігі | `internal/server/middleware.go` |
| 5 | Құпияларды қорғау: `.env`, `.gitignore`, баптау валидациясы | `internal/config`, `.env.example`, `.gitignore` |
| 6 | Тексеру: unit/интеграциялық тесттер + curl сценарийлері | `*_test.go`, төменде |
| + | Шифрлау: AES-256-GCM (құрылғыда емес, қоймада), aad арқылы иесіне байлау | `internal/security/crypto.go` |
| + | Brute-force: email бойынша 5 қате = 15 мин бұғат, IP бойынша 30 сұраныс/мин | `internal/ratelimit` |
| + | HTTP тақырыптары, timeout-тар, журналда құпиялардың болмауы | `middleware.go`, `main.go` |

## Қауіп-қатерлер және қарсы шаралар

| Қауіп | Шара |
|---|---|
| Парольдер ашық күйде сақталады | PBKDF2-HMAC-SHA256, 600 000 итерация, әр пароль үшін кездейсоқ salt |
| Парольді жылдам салыстыру арқылы болжау (timing) | `subtle.ConstantTimeCompare`, жоқ пайдаланушыға да `DummyVerify` |
| Email бар-жоғын білу (user enumeration) | Кіру кезінде бірдей жауап `invalid email or password` |
| Парольді подбор ету | Email бойынша бұғат (429 + `Retry-After`), IP бойынша шек |
| Токенді жалғау | HMAC қолтаңба, `alg=none` қабылданбайды, `exp` тексеріледі |
| Басқа адамның жазбасына қол жеткізу (IDOR) | Барлық сұраныста иесі тексеріледі, бөтен жазба үшін 404 |
| Қоймадан деректердің ағуы | AES-256-GCM, `aad = ownerID:noteID` |
| Қате/үлкен/артық JSON | `DisallowUnknownFields`, 64 КБ шек, Content-Type тексеру |
| Кілттердің репозиторийге түсуі | `.env` `.gitignore`-да, `.env.example` тек бос шаблон |
| Әлсіз кілтпен іске қосу | `config.Load` қысқа `JWT_SECRET` пен қате `ENC_KEY` болса қосылмайды |
| Slowloris және т.б. | `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `MaxHeaderBytes` |

## Іске қосу

```bash
cd SecureNotes
cp .env.example .env
go run ./cmd/genkeys        # шыққан JWT_SECRET және ENC_KEY мәндерін .env ішіне қойыңыз
go run .                    # сервер :8080
go test ./...               # барлық тесттер
```

Go 1.22 немесе жаңасы керек.

## Тексеру сценарийлері

Төмендегі жауаптар нақты іске қосудан алынған.

```bash
B=http://127.0.0.1:8080; J='Content-Type: application/json'
```

| № | Сценарий | Команда | Нәтиже |
|---|---|---|---|
| 1 | Бос өрістер | `curl -X POST $B/register -H "$J" -d '{"email":"","password":""}'` | 400 `email is required` |
| 2 | Қате email | `... -d '{"email":"abc@","password":"Strong12345"}'` | 400 `email format is invalid` |
| 3 | Қысқа пароль | `... -d '{"email":"a@b.kz","password":"abc"}'` | 400 `password must be at least 10 characters` |
| 4 | Дұрыс тіркелу | `... -d '{"email":"a@b.kz","password":"Strong12345"}'` | 201, `id` және `email` (хэш жоқ) |
| 5 | Қате пароль | `curl -X POST $B/login -H "$J" -d '{"email":"a@b.kz","password":"Wrong12345"}'` | 401 `invalid email or password` |
| 6 | Токенсіз қорғалған маршрут | `curl -i $B/notes` | 401 Unauthorized |
| 7 | Дұрыс кіру, жазба құру | `curl -X POST $B/notes -H "$J" -H "Authorization: Bearer $TOKEN" -d '{"title":"Тест","body":"Құпия мәтін"}'` | 201, жазба қайтты |
| 8 | Жазбалар тізімі | `curl $B/notes -H "Authorization: Bearer $TOKEN"` | 200, өз жазбалары |
| 9 | Қауіпсіздік тақырыптары | `curl -i $B/health` | `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`, `Cache-Control: no-store` |
| 10 | 5 рет қате пароль, содан соң дұрыс | цикл + login | 6-шы сұраныс 429 `Retry-After: 900` |
| 11 | Басқа пайдаланушының жазбасы | Bob токенімен `GET /notes/{aliceNoteId}` | 404 (интеграциялық тест) |
| 12 | Қоймада шифрлау | `TestNotesEncryptedAtRest` | `Blob` ішінде ашық мәтін жоқ |

Тесттер: `go test -v ./...`. Қамтылғаны: PBKDF2 анықтамалық векторлары, JWT (бұзылған
қолтаңба, мерзімі өткен, `alg=none`), AES-GCM (басқа кілт, басқа aad, бұзылған блок),
валидация, бұғаттау, IDOR, дене өлшемі, тақырыптар.

## Git

```bash
git init
git checkout -b feature/security-measures
git status
git add .
git commit -m "security: add authentication, validation and encryption"
git push origin feature/security-measures
```

## Шектеулер

Қойма жад ішінде (қайта іске қосқанда деректер жоғалады), бұл оқу жобасы. Нақты жүйеде:
дерекқор (PostgreSQL), HTTPS (TLS немесе reverse proxy), refresh-токендер, кілттерді
secret manager-де сақтау, бұғатты бірнеше инстанс арасында ортақ ету (Redis).
