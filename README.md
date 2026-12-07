# IAM Service (.NET 8 + SQL Server)

A production-ready **Identity and Access Management (IAM)** service built with **C# / .NET 8**, **SQL Server (EF Core 8)**, **JWT Bearer Authentication**, **Refresh Token Rotation & Reuse Detection**, **Role-Based Access Control (RBAC)** with granular permissions, and **Security Audit Logging**.

## Architecture

This project follows **Domain-Driven Design (DDD)** and **Hexagonal Architecture (Ports and Adapters)**:

```
src/
├── IamService.Domain/              # Pure domain entities, enums, exceptions, and repository interfaces
│   ├── Entities/                   # User, Role, Permission, RefreshToken, AuditLog
│   ├── Enums/                      # UserStatus
│   ├── Exceptions/                 # DomainException hierarchy
│   └── Repositories/               # Repository interfaces (owned by Domain)
├── IamService.Application/         # Use cases, commands/results, mappers, and external service ports
│   ├── DTOs/Commands/              # Input command records
│   ├── DTOs/Results/               # Output result records
│   ├── Mappers/                    # Domain -> Result mappers
│   ├── Ports/In/                   # Use case interfaces
│   ├── Ports/Out/                  # External ports (IPasswordHasherPort, ITokenGeneratorPort, IClockPort)
│   └── UseCases/                   # Use case implementations (Auth, Users, Roles, Permissions, Audit)
├── IamService.Infrastructure/      # SQL Server persistence & external service adapters
│   ├── Adapters/                   # PBKDF2 PasswordHasher, JWT TokenGenerator, SystemClock
│   └── Persistence/                # EF Core IamDbContext, SQL Server configs, migrations, repositories, seeder
└── IamService.Api/                 # ASP.NET Core Web API, Swagger, ProblemDetails middleware, RBAC attributes
tests/
└── IamService.UnitTests/           # Domain, Application use case, and Infrastructure tests
```

## Key Features

- **Authentication & Token Lifecycle**:
  - User registration, login (username or email), JWT access tokens, and rotating refresh tokens.
  - Refresh token reuse detection (replaying a revoked refresh token revokes all active tokens for that user).
  - Account lockout after 5 failed login attempts (15-minute lockout window).
  - PBKDF2-SHA256 password hashing (100,000 iterations, random salt, fixed-time verification).
- **RBAC (Users, Roles & Permissions)**:
  - Granular permission claims (`users:read`, `users:write`, `users:assign-roles`, `roles:read`, `roles:write`, `permissions:read`, `permissions:write`, `audit:read`).
  - Dynamic `[RequirePermission("...")]` authorization policy provider.
- **SQL Server Persistence**:
  - Entity Framework Core 8 with SQL Server provider, Fluent API schema configuration, unique indexes, and EF migrations (`InitialCreate`).
  - Automatic permission/role seeding (`Admin`, `User`) and optional bootstrap admin account.
- **Audit Trail & Health Checks**:
  - Persisted security audit logs (`Auth.Register`, `Auth.Login`, `Auth.Refresh`, `Auth.TokenReuseDetected`, `Auth.Revoke`, `Auth.ChangePassword`).
  - `/health` endpoint with SQL Server DB health check.

## Quick Start (Docker Compose)

Run SQL Server 2022 and the IAM API together:

```bash
docker compose up --build
```

- API / Swagger UI: `http://localhost:8080/swagger`
- Health Check: `http://localhost:8080/health`
- Default seeded admin in `Development`: `admin` / `AdminPassword123!` (configured in `src/IamService.Api/appsettings.Development.json`).

## Local Development (.NET 8 SDK)

1. Ensure SQL Server is running (or start just SQL Server via `docker compose up -d sqlserver`).
2. Update `ConnectionStrings:DefaultConnection` and `Jwt:SecretKey` in `src/IamService.Api/appsettings.Development.json` if needed.
3. Run the API (auto-migration and seeding are enabled by `Database:AutoMigrate=true`):

```bash
dotnet restore
dotnet run --project src/IamService.Api
```

### Running Tests

```bash
dotnet test
```

### Managing EF Core Migrations

```bash
dotnet tool restore
dotnet ef migrations add <MigrationName> --project src/IamService.Infrastructure --startup-project src/IamService.Api --output-dir Persistence/Migrations
dotnet ef database update --project src/IamService.Infrastructure --startup-project src/IamService.Api
```

## API Endpoints

| Group | Method | Route | Permission |
|-------|--------|-------|------------|
| Auth | `POST` | `/api/v1/auth/register` | Public |
| Auth | `POST` | `/api/v1/auth/login` | Public |
| Auth | `POST` | `/api/v1/auth/refresh` | Public |
| Auth | `POST` | `/api/v1/auth/revoke` | Authenticated |
| Auth | `POST` | `/api/v1/auth/logout-all` | Authenticated |
| Auth | `POST` | `/api/v1/auth/change-password` | Authenticated |
| Auth | `GET` | `/api/v1/auth/me` | Authenticated |
| Auth | `PUT` | `/api/v1/auth/me` | Authenticated |
| Auth | `GET` | `/api/v1/auth/sessions` | Authenticated |
| Auth | `DELETE` | `/api/v1/auth/sessions/{sessionId}` | Authenticated |
| 2FA | `GET` | `/api/v1/auth/2fa/status` | Authenticated |
| 2FA | `POST` | `/api/v1/auth/2fa/setup` | Authenticated |
| 2FA | `POST` | `/api/v1/auth/2fa/enable` | Authenticated |
| 2FA | `POST` | `/api/v1/auth/2fa/verify-login` | Public (2FA challenge token) |
| 2FA | `POST` | `/api/v1/auth/2fa/recovery-codes/regenerate` | Authenticated |
| 2FA | `POST` | `/api/v1/auth/2fa/disable` | Authenticated |
| Users | `GET` | `/api/v1/users` | `users:read` |
| Users | `GET` | `/api/v1/users/{id}` | `users:read` |
| Users | `POST` | `/api/v1/users` | `users:write` |
| Users | `PUT` | `/api/v1/users/{id}` | `users:write` |
| Users | `DELETE` | `/api/v1/users/{id}` | `users:write` |
| Users | `PUT` | `/api/v1/users/{id}/roles` | `users:assign-roles` |
| Users | `POST` | `/api/v1/users/{id}/unlock` | `users:write` |
| Users | `POST` | `/api/v1/users/{id}/reset-password` | `users:write` |
| Users | `POST` | `/api/v1/users/{id}/reset-2fa` | `users:write` |
| Roles | `GET` | `/api/v1/roles` | `roles:read` |
| Roles | `GET` | `/api/v1/roles/{id}` | `roles:read` |
| Roles | `POST` | `/api/v1/roles` | `roles:write` |
| Roles | `PUT` | `/api/v1/roles/{id}` | `roles:write` |
| Roles | `DELETE` | `/api/v1/roles/{id}` | `roles:write` |
| Roles | `PUT` | `/api/v1/roles/{id}/permissions` | `roles:write` |
| Permissions | `GET` | `/api/v1/permissions` | `permissions:read` |
| Permissions | `POST` | `/api/v1/permissions` | `permissions:write` |
| Audit Logs | `GET` | `/api/v1/audit-logs` | `audit:read` |
