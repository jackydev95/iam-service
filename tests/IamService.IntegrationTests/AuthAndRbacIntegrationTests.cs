using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using IamService.Api.Contracts.Requests;
using IamService.Api.Contracts.Responses;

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
}
