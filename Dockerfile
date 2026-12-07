FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src

COPY ["IamService.sln", "./"]
COPY ["src/IamService.Domain/IamService.Domain.csproj", "src/IamService.Domain/"]
COPY ["src/IamService.Application/IamService.Application.csproj", "src/IamService.Application/"]
COPY ["src/IamService.Infrastructure/IamService.Infrastructure.csproj", "src/IamService.Infrastructure/"]
COPY ["src/IamService.Api/IamService.Api.csproj", "src/IamService.Api/"]
RUN dotnet restore "src/IamService.Api/IamService.Api.csproj"

COPY . .
WORKDIR "/src/src/IamService.Api"
RUN dotnet publish "IamService.Api.csproj" -c Release -o /app/publish /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:8.0 AS final
WORKDIR /app
EXPOSE 8080
ENV ASPNETCORE_URLS=http://+:8080

COPY --from=build /app/publish .
ENTRYPOINT ["dotnet", "IamService.Api.dll"]
