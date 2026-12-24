using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;

namespace BlazorServerClient.Authentication;

/// <summary>
/// Login and logout write the cookie, so they need a real HTTP request: a component cannot do it from an event handler. The
/// components reach these addresses with a full page load (<c>forceLoad: true</c>) or with a form post.
/// </summary>
public static class AuthenticationEndpoints
{
    public static void MapAuthenticationEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/authentication");

        group.MapGet("/login", (string? returnUrl) =>
            TypedResults.Challenge(Properties(returnUrl), [OpenIdConnectDefaults.AuthenticationScheme]));

        // [FromForm] also makes the endpoint require the antiforgery token.
        // It signs out of this application (the cookie) and of the server (OpenID Connect).
        group.MapPost("/logout", ([FromForm] string? returnUrl) =>
            TypedResults.SignOut(Properties(returnUrl),
                [CookieAuthenticationDefaults.AuthenticationScheme, OpenIdConnectDefaults.AuthenticationScheme]));

        // The page of the server where the users manage their account.
        group.MapGet("/manage", RedirectHttpResult (HttpRequest request, IConfiguration configuration) =>
            TypedResults.Redirect(new Uri(new Uri(configuration["Oidc:Authority"]!), "Account/Manage") + new QueryBuilder
            {
                { "clientid", configuration["Oidc:ClientId"]! },
                { "returnurl", $"{request.Scheme}://{request.Host}{request.PathBase}/" },
            }.ToString())).RequireAuthorization();
    }

    // Only local addresses: anything else would allow a link to this application to send the user to another site after the login.
    private static AuthenticationProperties Properties(string? returnUrl) => new()
    {
        RedirectUri = RedirectHttpResult.IsLocalUrl(returnUrl) ? returnUrl : "/"
    };
}
