using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using System.Net;

namespace BlazorServerClient.Authentication;

/// <summary>
/// Gives the access token of the current user, renewing it when it is about to expire. The user comes from
/// <see cref="AuthenticationStateProvider"/>, which also works inside a circuit, and not from IHttpContextAccessor, which does not.
/// </summary>
public sealed class AccessTokenProvider(
    AuthenticationStateProvider authenticationStateProvider,
    UserSessionStore sessions,
    IOptionsMonitor<OpenIdConnectOptions> oidcOptions,
    TimeProvider timeProvider,
    ILogger<AccessTokenProvider> logger)
{
    private static readonly TimeSpan RenewBefore = TimeSpan.FromMinutes(1);

    /// <returns>The access token, or <c>null</c> when the user has to sign in again.</returns>
    public async Task<string?> GetAccessTokenAsync(CancellationToken cancellationToken = default)
    {
        var user = (await authenticationStateProvider.GetAuthenticationStateAsync()).User;
        if (sessions.Find(user) is not { } session)
        {
            return null;
        }

        if (!IsExpiring(session.Tokens))
        {
            return session.Tokens.AccessToken;
        }

        await session.RefreshLock.WaitAsync(cancellationToken);
        try
        {
            // Another tab may have renewed the tokens while this one was waiting.
            if (IsExpiring(session.Tokens))
            {
                if (await RefreshAsync(session.Tokens, cancellationToken) is not { } renewed)
                {
                    sessions.Remove(user);
                    return null;
                }

                session.Tokens = renewed;
            }

            return session.Tokens.AccessToken;
        }
        finally
        {
            session.RefreshLock.Release();
        }
    }

    private bool IsExpiring(UserTokens tokens) => timeProvider.GetUtcNow() + RenewBefore >= tokens.ExpiresAt;

    private async Task<UserTokens?> RefreshAsync(UserTokens tokens, CancellationToken cancellationToken)
    {
        if (tokens.RefreshToken is null)
        {
            return null;
        }

        var options = oidcOptions.Get(OpenIdConnectDefaults.AuthenticationScheme);
        var configuration = await options.ConfigurationManager!.GetConfigurationAsync(cancellationToken);

        using var content = new FormUrlEncodedContent(new Dictionary<string, string?>
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = options.ClientId,
            ["client_secret"] = options.ClientSecret,
            ["refresh_token"] = tokens.RefreshToken,
        });

        // Not cancelled when the user leaves the page: the server would have replaced the refresh token and nobody would know the new one.
        using var response = await options.Backchannel.PostAsync(configuration.TokenEndpoint, content, CancellationToken.None);
        var message = new OpenIdConnectMessage(await response.Content.ReadAsStringAsync(CancellationToken.None));

        if (response.StatusCode == HttpStatusCode.BadRequest)
        {
            // The refresh token has expired or was revoked. Any other error is a problem of the server, not of the session.
            logger.LogInformation("The session can no longer be renewed: {Error}", message.Error);
            return null;
        }

        response.EnsureSuccessStatusCode();
        logger.LogInformation("Access token renewed.");
        return UserTokens.FromResponse(message, timeProvider.GetUtcNow(), tokens);
    }
}
