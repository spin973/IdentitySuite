using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server;

namespace BlazorServerClient.Authentication;

/// <summary>
/// A circuit reads the user when it opens and never again: a page left open would stay signed in after the logout made in another
/// tab. This provider checks the session every minute and, when it is gone, signs the user out of the circuit.
/// </summary>
public sealed class SessionAuthenticationStateProvider(ILoggerFactory loggerFactory, UserSessionStore sessions)
    : RevalidatingServerAuthenticationStateProvider(loggerFactory)
{
    protected override TimeSpan RevalidationInterval => TimeSpan.FromMinutes(1);

    protected override Task<bool> ValidateAuthenticationStateAsync(AuthenticationState authenticationState, CancellationToken cancellationToken) =>
        Task.FromResult(sessions.Find(authenticationState.User) is not null);
}
