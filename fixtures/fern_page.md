# Login

Authenticate against the Core API.

```json
{
  "grant_type": "password",
  "client_id": "7",
  "client_secret": "a7f3c9e2b48d16a05c7e93f1b2d84c6079ae35f1",
  "username": "dev@example.com",
  "password": "Passw0rd@2026"
}
```

```bash
curl -X POST https://api.example.com/api/v2/core/login \
  -d 'client_secret=a7f3c9e2b48d16a05c7e93f1b2d84c6079ae35f1' \
  -d 'password=Passw0rd@2026'
```

Placeholders that must not be reported: `client_secret={{client_secret}}`,
`password=your_password_here`.
