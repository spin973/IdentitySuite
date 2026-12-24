[![IdentitySuite](https://img.shields.io/nuget/v/IdentitySuite.svg?style=plastic)](https://nuget.org/packages/IdentitySuite)

# IdentitySuite Demo Projects

This repository contains two demo projects that demonstrate how to configure the **IdentitySuite** library in different scenarios. There is also a **Clients** section where you can find configuration examples of some types of clients.

## Repository Structure

- **BasicConfiguration**: Minimum configuration required to get IdentitySuite up and running.
- **AdvancedConfiguration**: Advanced example with customization of OpenIddict endpoints.
- **Clients**: Some projects with minimal configuration to play with:
  - **BlazorClient**: Blazor web application in Interactive Auto mode (server and WebAssembly), Authorization code flow + PKCE, use access tokens for the Web API
  - **BlazorServerClient**: Blazor web application in Interactive Server mode, Authorization code flow + PKCE, keeps the tokens on the server and renews them, use access tokens for the Web API
  - **MvcClient**: ASP.NET Core MVC web application, a server-side application using OpenID Connect, use access tokens for the Web API
  - **ClientCredentialFlow**: Console application, a client using the Client Credentials flow, request access tokens for the Web API
  - **ResourceOwnerPassword**: Console application, a client using the Resource Owner Password Credentials flow, request access tokens for the Web API
  - **DeviceAuthorizationFlow**: Console application, a client using the Device Authorization flow, request access tokens for the Web API
  - **WebApi**: ASP.NET Core Web API application, a resource using introspection to validate tokens
  - More to come

## First run

These steps apply to both `BasicConfiguration` and `AdvancedConfiguration`. Run one of them at a time: they use the same port.

1. Trust the ASP.NET Core development certificate, if you haven't already: `dotnet dev-certs https --trust`
2. Open `IdentitySuite/identitySuiteSettings.Development.json` in the project folder and, before starting the server:
   - check the connection string in `ConnectionStrings` (SQL Server LocalDB by default)
   - in the `Database` section change `"Initialize": false` to `"Initialize": true`, so that the database is created
3. From the project folder, start the server on `https://localhost:5000`, the address used by all the clients: `dotnet run --launch-profile https`
4. Look in the console for the line `Generated initial password for seed user admin@IdentitySuite.local` and **save the password**: it is random and is written only once. The same line is in the `IdentitySuite/logs` folder

The first run creates the database, fills it with the sample clients (`IdentitySuite/seedData.Development.json`) and sets `"Initialize"` back to `false`. From then on just start the server: step 2 is no longer needed.

> **Warning**: `"Initialize": true` **deletes and recreates** the database in the connection string. Set it again only to start from scratch, and never point it to a database you want to keep.

## BasicConfiguration

The project in the `BasicConfiguration` folder shows the essential configuration to integrate IdentitySuite into your project.

To start it, follow the steps in [First run](#first-run).

## AdvancedConfiguration

The project in the `AdvancedConfiguration` folder demonstrates how to customize OpenIddict endpoints to meet your specific needs.

### Demonstrated Features
- Customize the authorization, consent, token, user info, logout and device verification endpoints

To start it, follow the steps in [First run](#first-run).


## Using Clients

You can use the clients in the `Clients` folder to test the IdentitySuite server. Each client has its own configuration and can run independently or simultaneously (according to your license). Each client has the ability to call the `WebApi` server (weatherforecast endpoint) to verify that authentication is working.

1. Start `BasicConfiguration` or `AdvancedConfiguration`
2. Start `Clients/WebApi` with `dotnet run --launch-profile https`
3. Start the client. For `BlazorClient`, `BlazorServerClient` and `MvcClient` use the `https` profile too

> **Note**: without a license key the server runs in free mode, which allows 3 different clients. This repository has 5 of them (`BlazorClient`, `BlazorServerClient`, `MvcClient`, `ClientCredentialFlow` and `DeviceAuthorizationFlow`; `ResourceOwnerPassword` doesn't use a client id): the fourth one to request a token gets the `unauthorized_client` error.

### BlazorClient or BlazorServerClient?

The login is the same, what comes after it is not:

- **BlazorClient** (Interactive Auto) also runs in the browser. The calls to the Web API go through its server, which reads the token from the authentication cookie.
- **BlazorServerClient** (Interactive Server) runs only on the server. Once the page is open there is no HTTP request to read the cookie from, so the tokens stay in the memory of the server (`UserSessionStore`), are renewed there (`AccessTokenProvider`) and never reach the browser. The memory is lost at every restart, and the users go through the login again: with more than one server use a shared store.

The client secrets in this repository are samples: in your application generate a new one and keep it out of the source code, for example in the [user secrets](https://learn.microsoft.com/aspnet/core/security/app-secrets) or in an environment variable.

If your database was created before `BlazorServerClient` was added, the client is missing: the sample clients are written only at the first run. Create it in the administration pages of the server, copying the values from `IdentitySuite/seedData.Development.json`.

`ResourceOwnerPassword` asks for the administrator password shown at the first run. This flow is included only for legacy applications: prefer the authorization code flow for new ones.

In Visual Studio you can start the server and the clients together with the launch profiles in `IdentitySuiteExamples.slnLaunch`. On the first run start the server alone, so that the database is ready before the console clients use it.

## 📚 Documentation & Commercial Options

For **documentation** and **commercial licensing**, visit our official website:

🔗 **[IdentitySuite Official Website](https://identitysuite.net)**

## Support

For documentation, please refer to the [IdentitySuite documentation](https://identitysuite.net/documentation). The documentation provides detailed information on how to use the library, including configuration, usage examples, and advanced features.

For issues or questions, open an [issue](https://github.com/spin973/IdentitySuite/issues) on GitHub.

## Useful links

- [What's New](https://identitysuite.net/documentation/WhatsNew)
- [Upgrade documentations](https://identitysuite.net/documentation/Migrations)
- [Changelog](https://identitysuite.net/documentation/ChangeLog)

## ⚖️ License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
