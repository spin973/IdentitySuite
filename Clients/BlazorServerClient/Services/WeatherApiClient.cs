using BlazorServerClient.Authentication;
using System.Net;
using System.Net.Http.Headers;

namespace BlazorServerClient.Services;

public sealed record WeatherForecast(DateOnly Date, int TemperatureC, int TemperatureF, string? Summary);

/// <summary>
/// Calls the Web API with the token of the user. The token is added here and not in a DelegatingHandler: IHttpClientFactory creates
/// the handlers in a scope of their own, where AuthenticationStateProvider does not know the user of the circuit.
/// </summary>
public sealed class WeatherApiClient(HttpClient httpClient, AccessTokenProvider accessTokenProvider)
{
    /// <returns>The forecasts, or <c>null</c> when the user has to sign in again.</returns>
    public async Task<WeatherForecast[]?> GetForecastsAsync(CancellationToken cancellationToken = default)
    {
        if (await accessTokenProvider.GetAccessTokenAsync(cancellationToken) is not { } accessToken)
        {
            return null;
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, "weatherforecast");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

        using var response = await httpClient.SendAsync(request, cancellationToken);
        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            return null;
        }

        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<WeatherForecast[]>(cancellationToken) ?? [];
    }
}
