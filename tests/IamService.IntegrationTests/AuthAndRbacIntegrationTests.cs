using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using IamService.Api.Contracts.Requests;
using IamService.Api.Contracts.Responses;
using IamService.Infrastructure.Adapters;

namespace IamService.IntegrationTests;

public sealed class AuthAndRbacIntegrationTests : IClassFixture<IamWebApplicationFactory>
{
    private readonly IamWebApplicationFactory _factory;
    private readonly HttpClient _client;

    public AuthAndRbacIntegrationTests(IamWebApplicationFactory factory)
    {
        _factory = factory;
        _client = factory.CreateClient();
    }

    [Fact]
    public async Task HealthEndpoint_ReturnsHealthy()
    {
        var response = await _client.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task RegisterLoginRefreshAndReuseDetection_WorksEndToEnd()
    {
        var registerRes = await _client.PostAsJsonAsync(
            "/api/v1/auth/register",
            new RegisterRequest("alice1", "alice1@example.com", "StrongPass1", "Alice", "One"));

        Assert.Equal(HttpStatusCode.Created, registerRes.StatusCode);
        var auth = await registerRes.Content.ReadFromJsonAsync<AuthResponse>();
        Assert.NotNull(auth);
        Assert.NotNull(auth.User);
        Assert.NotNull(auth.RefreshToken);
        Assert.Contains("User", auth.User.Roles);

        using var authedClient = _factory.CreateClient();
        authedClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auth.AccessToken);

        // Self-service profile endpoints
        var meRes = await authedClient.GetAsync("/api/v1/auth/me");
        Assert.Equal(HttpStatusCode.OK, meRes.StatusCode);

        var updateMeRes = await authedClient.PutAsJsonAsync(
            "/api/v1/auth/me",
            new UpdateOwnProfileRequest("alice1.updated@example.com", "Alice", "Updated"));
        Assert.Equal(HttpStatusCode.OK, updateMeRes.StatusCode);
        var updatedUser = await updateMeRes.Content.ReadFromJsonAsync<UserResponse>();
        Assert.NotNull(updatedUser);
        Assert.Equal("alice1.updated@example.com", updatedUser.Email);

        // Standard User cannot list all users (403 Forbidden)
        var forbiddenUsersRes = await authedClient.GetAsync("/api/v1/users");
        Assert.Equal(HttpStatusCode.Forbidden, forbiddenUsersRes.StatusCode);

        // Active sessions list contains initial session
        var sessions = await authedClient.GetFromJsonAsync<List<SessionResponse>>("/api/v1/auth/sessions");
        Assert.NotNull(sessions);
        Assert.Single(sessions);

        // Refresh token rotates token
        var refreshRes = await _client.PostAsJsonAsync(
            "/api/v1/auth/refresh",
            new RefreshTokenRequest(auth.RefreshToken));
        Assert.Equal(HttpStatusCode.OK, refreshRes.StatusCode);
        var rotated = await refreshRes.Content.ReadFromJsonAsync<AuthResponse>();
        Assert.NotNull(rotated);
        Assert.NotNull(rotated.RefreshToken);
        Assert.NotEqual(auth.RefreshToken, rotated.RefreshToken);

        // Replaying old refresh token triggers reuse detection (401) and revokes new token too
        var replayRes = await _client.PostAsJsonAsync(
            "/api/v1/auth/refresh",
            new RefreshTokenRequest(auth.RefreshToken));
        Assert.Equal(HttpStatusCode.Unauthorized, replayRes.StatusCode);

        var revokedFollowupRes = await _client.PostAsJsonAsync(
            "/api/v1/auth/refresh",
            new RefreshTokenRequest(rotated.RefreshToken));
        Assert.Equal(HttpStatusCode.Unauthorized, revokedFollowupRes.StatusCode);
    }

    [Fact]
    public async Task AdminWorkflow_CreateRoleUserAssignRolesAndReadAuditLogs_WorksEndToEnd()
    {
        var loginRes = await _client.PostAsJsonAsync(
            "/api/v1/auth/login",
            new LoginRequest("admin", "AdminPassword123!"));

        Assert.Equal(HttpStatusCode.OK, loginRes.StatusCode);
        var adminAuth = await loginRes.Content.ReadFromJsonAsync<AuthResponse>();
        Assert.NotNull(adminAuth);
        Assert.NotNull(adminAuth.User);
        Assert.Contains("Admin", adminAuth.User.Roles);

        using var adminClient = _factory.CreateClient();
        adminClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminAuth.AccessToken);

        // List permissions
        var permissions = await adminClient.GetFromJsonAsync<List<PermissionResponse>>("/api/v1/permissions");
        Assert.NotNull(permissions);
        Assert.True(permissions.Count >= 8);

        var usersReadPerm = permissions.First(p => p.Code == "users:read");

        // Create custom role
        var createRoleRes = await adminClient.PostAsJsonAsync(
            "/api/v1/roles",
            new CreateRoleRequest("SupportReader", "Can read users", [usersReadPerm.Id]));
        Assert.Equal(HttpStatusCode.Created, createRoleRes.StatusCode);
        var role = await createRoleRes.Content.ReadFromJsonAsync<RoleResponse>();
        Assert.NotNull(role);

        // Create user with custom role
        var createUserRes = await adminClient.PostAsJsonAsync(
            "/api/v1/users",
            new CreateUserRequest("support01", "support01@example.com", "SupportPass1", "Support", "Agent", [role.Id]));
        Assert.Equal(HttpStatusCode.Created, createUserRes.StatusCode);
        var createdUser = await createUserRes.Content.ReadFromJsonAsync<UserResponse>();
        Assert.NotNull(createdUser);
        Assert.Contains("users:read", createdUser.Permissions);

        // Admin reset password & unlock user
        var resetRes = await adminClient.PostAsJsonAsync(
            $"/api/v1/users/{createdUser.Id}/reset-password",
            new AdminResetPasswordRequest("SupportPass2"));
        Assert.Equal(HttpStatusCode.NoContent, resetRes.StatusCode);

        var unlockRes = await adminClient.PostAsync($"/api/v1/users/{createdUser.Id}/unlock", null);
        Assert.Equal(HttpStatusCode.OK, unlockRes.StatusCode);

        // Audit logs should record admin operations
        var auditLogs = await adminClient.GetFromJsonAsync<PagedResponse<AuditLogResponse>>("/api/v1/audit-logs?page=1&pageSize=20");
        Assert.NotNull(auditLogs);
        Assert.Contains(auditLogs.Items, l => l.Action == "Users.Create");
        Assert.Contains(auditLogs.Items, l => l.Action == "Users.ResetPassword");
        Assert.Contains(auditLogs.Items, l => l.Action == "Users.Unlock");
    }

    [Fact]
    public async Task TwoFactorLifecycle_SetupEnableVerifyRecoveryRegenerateAndDisable_WorksEndToEnd()
    {
        // Register user
        var registerRes = await _client.PostAsJsonAsync(
            "/api/v1/auth/register",
            new RegisterRequest("totpuser", "totpuser@example.com", "StrongPass1", "Totp", "User"));
        Assert.Equal(HttpStatusCode.Created, registerRes.StatusCode);
        var initialAuth = await registerRes.Content.ReadFromJsonAsync<AuthResponse>();
        Assert.NotNull(initialAuth);
        Assert.False(initialAuth.RequiresTwoFactor);

        using var userClient = _factory.CreateClient();
        userClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", initialAuth.AccessToken);

        // Initial 2FA status is disabled
        var statusBefore = await userClient.GetFromJsonAsync<TwoFactorStatusResponse>("/api/v1/auth/2fa/status");
        Assert.NotNull(statusBefore);
        Assert.False(statusBefore.Enabled);

        // Setup 2FA
        var setupRes = await userClient.PostAsync("/api/v1/auth/2fa/setup", null);
        Assert.Equal(HttpStatusCode.OK, setupRes.StatusCode);
        var setup = await setupRes.Content.ReadFromJsonAsync<TwoFactorSetupResponse>();
        Assert.NotNull(setup);
        Assert.StartsWith("otpauth://totp/", setup.OtpAuthUri);

        // Enable 2FA using computed TOTP code
        var totpAdapter = new TotpServiceAdapter();
        var totpCode = totpAdapter.ComputeCode(setup.SecretKey, DateTime.UtcNow);
        var enableRes = await userClient.PostAsJsonAsync("/api/v1/auth/2fa/enable", new EnableTwoFactorRequest(totpCode));
        Assert.Equal(HttpStatusCode.OK, enableRes.StatusCode);
        var recoveryPayload = await enableRes.Content.ReadFromJsonAsync<RecoveryCodesResponse>();
        Assert.NotNull(recoveryPayload);
        Assert.Equal(8, recoveryPayload.RecoveryCodes.Count);

        // Login now returns a 2FA challenge instead of full access tokens
        var loginRes = await _client.PostAsJsonAsync(
            "/api/v1/auth/login",
            new LoginRequest("totpuser", "StrongPass1"));
        Assert.Equal(HttpStatusCode.OK, loginRes.StatusCode);
        var challengeAuth = await loginRes.Content.ReadFromJsonAsync<AuthResponse>();
        Assert.NotNull(challengeAuth);
        Assert.True(challengeAuth.RequiresTwoFactor);
        Assert.Null(challengeAuth.AccessToken);
        Assert.False(string.IsNullOrWhiteSpace(challengeAuth.TwoFactorToken));

        // 2FA challenge token MUST NOT be accepted as a regular Bearer token
        using var challengeBearerClient = _factory.CreateClient();
        challengeBearerClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", challengeAuth.TwoFactorToken);
        var blockedMeRes = await challengeBearerClient.GetAsync("/api/v1/auth/me");
        Assert.Equal(HttpStatusCode.Unauthorized, blockedMeRes.StatusCode);

        // Verify login using a one-time recovery code
        var firstRecoveryCode = recoveryPayload.RecoveryCodes[0];
        var verifyRes = await _client.PostAsJsonAsync(
            "/api/v1/auth/2fa/verify-login",
            new VerifyTwoFactorLoginRequest(challengeAuth.TwoFactorToken!, firstRecoveryCode));
        Assert.Equal(HttpStatusCode.OK, verifyRes.StatusCode);
        var verifiedAuth = await verifyRes.Content.ReadFromJsonAsync<AuthResponse>();
        Assert.NotNull(verifiedAuth);
        Assert.False(verifiedAuth.RequiresTwoFactor);
        Assert.False(string.IsNullOrWhiteSpace(verifiedAuth.AccessToken));
        Assert.True(verifiedAuth.User!.TwoFactorEnabled);

        // Reusing the same recovery code must fail
        var reuseRecoveryRes = await _client.PostAsJsonAsync(
            "/api/v1/auth/2fa/verify-login",
            new VerifyTwoFactorLoginRequest(challengeAuth.TwoFactorToken!, firstRecoveryCode));
        Assert.Equal(HttpStatusCode.Unauthorized, reuseRecoveryRes.StatusCode);

        // Status now shows 7 remaining recovery codes
        using var verifiedClient = _factory.CreateClient();
        verifiedClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", verifiedAuth.AccessToken);
        var statusAfter = await verifiedClient.GetFromJsonAsync<TwoFactorStatusResponse>("/api/v1/auth/2fa/status");
        Assert.NotNull(statusAfter);
        Assert.True(statusAfter.Enabled);
        Assert.Equal(7, statusAfter.RemainingRecoveryCodes);

        // Regenerate recovery codes
        var regenCode = totpAdapter.ComputeCode(setup.SecretKey, DateTime.UtcNow);
        var regenRes = await verifiedClient.PostAsJsonAsync(
            "/api/v1/auth/2fa/recovery-codes/regenerate",
            new RegenerateRecoveryCodesRequest("StrongPass1", regenCode));
        Assert.Equal(HttpStatusCode.OK, regenRes.StatusCode);
        var regenerated = await regenRes.Content.ReadFromJsonAsync<RecoveryCodesResponse>();
        Assert.NotNull(regenerated);
        Assert.Equal(8, regenerated.RecoveryCodes.Count);

        // Disable 2FA
        var disableCode = totpAdapter.ComputeCode(setup.SecretKey, DateTime.UtcNow);
        var disableRes = await verifiedClient.PostAsJsonAsync(
            "/api/v1/auth/2fa/disable",
            new DisableTwoFactorRequest("StrongPass1", disableCode));
        Assert.Equal(HttpStatusCode.NoContent, disableRes.StatusCode);

        // Subsequent login succeeds directly without 2FA
        var finalLoginRes = await _client.PostAsJsonAsync(
            "/api/v1/auth/login",
            new LoginRequest("totpuser", "StrongPass1"));
        Assert.Equal(HttpStatusCode.OK, finalLoginRes.StatusCode);
        var finalAuth = await finalLoginRes.Content.ReadFromJsonAsync<AuthResponse>();
        Assert.NotNull(finalAuth);
        Assert.False(finalAuth.RequiresTwoFactor);
        Assert.False(string.IsNullOrWhiteSpace(finalAuth.AccessToken));
    }
}
