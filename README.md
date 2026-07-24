# Advanced Authentication Flow

[![.NET 10](https://img.shields.io/badge/.NET-10.0-purple.svg)](https://dotnet.microsoft.com/)
[![JWT](https://img.shields.io/badge/Auth-JWT-orange.svg)]()
[![2FA](https://img.shields.io/badge/Security-TOTP_2FA-red.svg)]()
[![BCrypt](https://img.shields.io/badge/Hashing-BCrypt_wf12-blue.svg)]()

Enterprise-grade authentication system demonstrating the security patterns used in digital identity, biometric, and digital certificate platforms. Built from real-world experience implementing identity systems for public and private sector organizations.

## Security Patterns Implemented

### 1. 🔑 JWT with 15-minute Expiry
Short-lived tokens minimize the damage window if an access token is compromised. The JWT contains standard claims (`sub`, `email`, `name`, `jti`) with `ClockSkew = TimeSpan.Zero` for strict expiry enforcement.

### 2. 🔄 Refresh Token Rotation
Refresh tokens (7-day TTL) are **rotated on every use** — the old token is immediately revoked and a new one issued. If a stolen token is used, the legitimate user's next request will fail, triggering immediate detection.

### 3. 🔐 Two-Factor Authentication (TOTP)
Compatible with Google Authenticator, Authy, Microsoft Authenticator, and all TOTP apps. Uses the RFC 6238 time-based one-time password algorithm via `Otp.NET`.

### 4. 🛡️ BCrypt Password Hashing (Work Factor 12)
Industry-standard adaptive hashing. Work factor 12 means brute-force attacks require ~0.3 seconds per attempt per GPU — effectively infeasible at scale.

## Authentication Flow

```
POST /api/auth/register ──► Create user (BCrypt hash)
POST /api/auth/login ──────► Validate credentials
                                    │
                       ┌────────────┴────────────┐
                    2FA ON                     2FA OFF
                       │                          │
           { requiresTwoFactor: true }    Access Token (15min)
                       │                + Refresh Token (7 days)
          POST /api/auth/2fa/verify
            (TOTP code from app)
                       │
               Access Token (15min)
             + Refresh Token (7 days)
```

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/auth/register` | Register new user |
| POST | `/api/auth/login` | Login (JWT or 2FA challenge) |
| POST | `/api/auth/2fa/enable` | Enable TOTP 2FA |
| POST | `/api/auth/2fa/verify` | Verify code, get tokens |
| POST | `/api/auth/refresh` | Rotate refresh token |
| POST | `/api/auth/revoke/{userId}` | Revoke all sessions |

## Quick Start

```bash
cd Backend/AuthFlow.API
dotnet run
```

```bash
# 1. Register
curl -X POST http://localhost:5000/api/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"dev@example.com","password":"SecureP@ss123!","fullName":"Dev User"}'

# 2. Login (get tokens)
curl -X POST http://localhost:5000/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"dev@example.com","password":"SecureP@ss123!"}'

# 3. Enable 2FA (scan QrCodeUri with any authenticator app)
curl -X POST http://localhost:5000/api/auth/2fa/enable \
  -H 'Content-Type: application/json' \
  -d '{"email":"dev@example.com"}'

# 4. Refresh token rotation
curl -X POST http://localhost:5000/api/auth/refresh \
  -H 'Content-Type: application/json' \
  -d '{"refreshToken":"your-refresh-token-here"}'
```

## Technology Stack
- **.NET 10** · ASP.NET Core Web API
- **Microsoft.AspNetCore.Authentication.JwtBearer** · JWT validation
- **Otp.NET** · TOTP/2FA (RFC 6238)
- **BCrypt.Net-Next** · Password hashing (work factor 12)
- **EF Core InMemory** · Development persistence
