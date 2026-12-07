using IamService.Application.Ports.Out;
using IamService.Domain.Repositories;
using IamService.Infrastructure.Adapters;
using IamService.Infrastructure.Persistence;
using IamService.Infrastructure.Persistence.Repositories;
using IamService.Infrastructure.Persistence.Seed;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IamService.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddInfrastructure(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        services.Configure<JwtSettings>(configuration.GetSection(JwtSettings.SectionName));

        var connectionString = configuration.GetConnectionString("DefaultConnection")
            ?? throw new InvalidOperationException("Connection string 'DefaultConnection' is not configured.");

        services.AddDbContext<IamDbContext>(options =>
            options.UseSqlServer(connectionString, sqlOptions =>
            {
                sqlOptions.MigrationsAssembly(typeof(IamDbContext).Assembly.FullName);
                sqlOptions.EnableRetryOnFailure(
                    maxRetryCount: 5,
                    maxRetryDelay: TimeSpan.FromSeconds(10),
                    errorNumbersToAdd: null);
            }));

        // Domain Repositories
        services.AddScoped<IUserRepository, SqlUserRepository>();
        services.AddScoped<IRoleRepository, SqlRoleRepository>();
        services.AddScoped<IPermissionRepository, SqlPermissionRepository>();
        services.AddScoped<IRefreshTokenRepository, SqlRefreshTokenRepository>();
        services.AddScoped<IAuditLogRepository, SqlAuditLogRepository>();
        services.AddScoped<ITwoFactorRecoveryCodeRepository, SqlTwoFactorRecoveryCodeRepository>();
        services.AddScoped<IUnitOfWork, EfUnitOfWork>();

        // External Service Adapters (Ports Out)
        services.AddSingleton<IPasswordHasherPort, PasswordHasherAdapter>();
        services.AddSingleton<IClockPort, SystemClockAdapter>();
        services.AddSingleton<ITotpServicePort, TotpServiceAdapter>();
        services.AddScoped<ITokenGeneratorPort, JwtTokenGeneratorAdapter>();

        services.AddScoped<IamDataSeeder>();

        return services;
    }
}
