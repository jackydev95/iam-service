using IamService.Application.Ports.In;
using IamService.Application.UseCases.Audit;
using IamService.Application.UseCases.Auth;
using IamService.Application.UseCases.Permissions;
using IamService.Application.UseCases.Roles;
using IamService.Application.UseCases.Users;
using Microsoft.Extensions.DependencyInjection;

namespace IamService.Application;

public static class DependencyInjection
{
    public static IServiceCollection AddApplication(this IServiceCollection services)
    {
        services.AddScoped<IRegisterUseCase, RegisterUseCaseImpl>();
        services.AddScoped<ILoginUseCase, LoginUseCaseImpl>();
        services.AddScoped<IRefreshTokenUseCase, RefreshTokenUseCaseImpl>();
        services.AddScoped<IRevokeTokenUseCase, RevokeTokenUseCaseImpl>();
        services.AddScoped<IChangePasswordUseCase, ChangePasswordUseCaseImpl>();
        services.AddScoped<IUpdateOwnProfileUseCase, UpdateOwnProfileUseCaseImpl>();
        services.AddScoped<ILogoutAllUseCase, LogoutAllUseCaseImpl>();
        services.AddScoped<IListSessionsUseCase, ListSessionsUseCaseImpl>();
        services.AddScoped<IRevokeSessionUseCase, RevokeSessionUseCaseImpl>();
        services.AddScoped<IGetTwoFactorStatusUseCase, GetTwoFactorStatusUseCaseImpl>();
        services.AddScoped<ISetupTwoFactorUseCase, SetupTwoFactorUseCaseImpl>();
        services.AddScoped<IEnableTwoFactorUseCase, EnableTwoFactorUseCaseImpl>();
        services.AddScoped<IVerifyTwoFactorLoginUseCase, VerifyTwoFactorLoginUseCaseImpl>();
        services.AddScoped<IDisableTwoFactorUseCase, DisableTwoFactorUseCaseImpl>();
        services.AddScoped<IRegenerateRecoveryCodesUseCase, RegenerateRecoveryCodesUseCaseImpl>();

        services.AddScoped<ICreateUserUseCase, CreateUserUseCaseImpl>();
        services.AddScoped<IGetUserUseCase, GetUserUseCaseImpl>();
        services.AddScoped<IListUsersUseCase, ListUsersUseCaseImpl>();
        services.AddScoped<IUpdateUserUseCase, UpdateUserUseCaseImpl>();
        services.AddScoped<IDeleteUserUseCase, DeleteUserUseCaseImpl>();
        services.AddScoped<IAssignRolesToUserUseCase, AssignRolesToUserUseCaseImpl>();
        services.AddScoped<IUnlockUserUseCase, UnlockUserUseCaseImpl>();
        services.AddScoped<IAdminResetPasswordUseCase, AdminResetPasswordUseCaseImpl>();
        services.AddScoped<IAdminResetTwoFactorUseCase, AdminResetTwoFactorUseCaseImpl>();

        services.AddScoped<ICreateRoleUseCase, CreateRoleUseCaseImpl>();
        services.AddScoped<IGetRoleUseCase, GetRoleUseCaseImpl>();
        services.AddScoped<IListRolesUseCase, ListRolesUseCaseImpl>();
        services.AddScoped<IUpdateRoleUseCase, UpdateRoleUseCaseImpl>();
        services.AddScoped<IDeleteRoleUseCase, DeleteRoleUseCaseImpl>();
        services.AddScoped<IAssignPermissionsToRoleUseCase, AssignPermissionsToRoleUseCaseImpl>();

        services.AddScoped<ICreatePermissionUseCase, CreatePermissionUseCaseImpl>();
        services.AddScoped<IListPermissionsUseCase, ListPermissionsUseCaseImpl>();

        services.AddScoped<IListAuditLogsUseCase, ListAuditLogsUseCaseImpl>();

        return services;
    }
}
