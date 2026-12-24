using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using System.Security.Claims;

namespace BlazorServerClient.Authentication;

public static class UserSessionExtensions
{
    /// <summary>Connects <see cref="UserSessionStore"/> to the login, to the logout and to the check of the cookie.</summary>
    public static IServiceCollection AddUserSessions(this IServiceCollection services)
    {
        services.AddMemoryCache();
        services.AddSingleton<UserSessionStore>();

        services.AddOptions<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme)
            .Configure<UserSessionStore, TimeProvider>((options, sessions, timeProvider) =>
            {
                // The tokens go in the store, not in the cookie.
                options.SaveTokens = false;

                options.Events.OnTokenValidated = context =>
                {
                    var tokens = UserTokens.FromResponse(context.TokenEndpointResponse!, timeProvider.GetUtcNow());
                    ((ClaimsIdentity)context.Principal!.Identity!).AddClaim(sessions.Add(tokens));
                    return Task.CompletedTask;
                };

                options.Events.OnRedirectToIdentityProviderForSignOut = context =>
                {
                    // Tells the server which login is being closed, as the handler does by itself when the tokens are in the cookie.
                    context.ProtocolMessage.IdTokenHint = sessions.Find(context.HttpContext.User)?.Tokens.IdToken;
                    sessions.Remove(context.HttpContext.User);
                    return Task.CompletedTask;
                };
            });

        services.AddOptions<CookieAuthenticationOptions>(CookieAuthenticationDefaults.AuthenticationScheme)
            .Configure<UserSessionStore>((options, sessions) =>
                options.Events.OnValidatePrincipal = async context =>
                {
                    // A cookie without its session, for example after a restart: the user has to sign in again.
                    if (sessions.Find(context.Principal) is null)
                    {
                        context.RejectPrincipal();
                        await context.HttpContext.SignOutAsync(context.Scheme.Name);
                    }
                });

        services.AddSingleton(TimeProvider.System);
        return services;
    }
}
