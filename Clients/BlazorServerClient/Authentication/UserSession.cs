using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using System.Globalization;

namespace BlazorServerClient.Authentication;

/// <summary>The tokens of a signed-in user.</summary>
public sealed record UserTokens(string AccessToken, string? RefreshToken, string? IdToken, DateTimeOffset ExpiresAt)
{
    public static UserTokens FromResponse(OpenIdConnectMessage response, DateTimeOffset now, UserTokens? previous = null) => new(
        response.AccessToken,
        // The server may leave out the tokens that did not change.
        response.RefreshToken ?? previous?.RefreshToken,
        response.IdToken ?? previous?.IdToken,
        now + TimeSpan.FromSeconds(int.Parse(response.ExpiresIn, CultureInfo.InvariantCulture)));
}

/// <summary>A login of a user in a browser: every tab, so every circuit, of that browser shares it.</summary>
public sealed class UserSession(UserTokens tokens)
{
    public UserTokens Tokens { get; set; } = tokens;

    /// <summary>Lets one tab at a time renew the tokens: a refresh token can be used only once.</summary>
    public SemaphoreSlim RefreshLock { get; } = new(1, 1);
}
