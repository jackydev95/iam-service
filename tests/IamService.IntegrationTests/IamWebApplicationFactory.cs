using IamService.Infrastructure.Persistence;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace IamService.IntegrationTests;

public sealed class IamWebApplicationFactory : WebApplicationFactory<Program>
{
    private readonly string _databaseName = $"IamIntegrationDb_{Guid.NewGuid()}";

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");

        builder.ConfigureAppConfiguration((_, config) =>
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Jwt:SecretKey"] = "IntegrationTest_SuperSecretKey_AtLeast32Chars!",
                ["Database:AutoMigrate"] = "true",
                ["BootstrapAdmin:Username"] = "admin",
                ["BootstrapAdmin:Email"] = "admin@iam.local",
                ["BootstrapAdmin:Password"] = "AdminPassword123!"
            });
        });

        builder.ConfigureServices(services =>
        {
            services.RemoveAll<DbContextOptions<IamDbContext>>();
            services.AddDbContext<IamDbContext>(options =>
                options.UseInMemoryDatabase(_databaseName));
        });
    }
}
