using Microsoft.Extensions.Caching.Memory;
using System.Security.Claims;
using System.Security.Cryptography;

namespace BlazorServerClient.Authentication;

/// <summary>
/// Keeps the tokens in the memory of the server. The usual place, the authentication cookie, does not work with Interactive
/// Server: once the page is open the component talks to the server through a WebSocket, so there is no HttpContext to read the
/// cookie from and no response to write the renewed tokens to. The cookie holds only the key of the session.
/// <para>The sessions are lost when the application restarts: the users go through the login again, usually without typing the
/// password. With more than one server, replace the memory cache with a store shared by all of them.</para>
/// </summary>
public sealed class UserSessionStore(IMemoryCache cache)
{
    public const string SessionClaimType = "session_key";

    public static readonly TimeSpan IdleTimeout = TimeSpan.FromHours(8);

    /// <summary>Stores the tokens and returns the claim that leads back to them.</summary>
    public Claim Add(UserTokens tokens)
    {
        var key = RandomNumberGenerator.GetHexString(32);
        cache.Set(CacheKey(key), new UserSession(tokens), new MemoryCacheEntryOptions { SlidingExpiration = IdleTimeout });
        return new Claim(SessionClaimType, key);
    }

    public UserSession? Find(ClaimsPrincipal? user) =>
        user?.FindFirstValue(SessionClaimType) is { } key ? cache.Get<UserSession>(CacheKey(key)) : null;

    public void Remove(ClaimsPrincipal? user)
    {
        if (user?.FindFirstValue(SessionClaimType) is { } key)
        {
            cache.Remove(CacheKey(key));
        }
    }

    private static string CacheKey(string key) => $"user-session:{key}";
}
