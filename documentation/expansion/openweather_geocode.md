# OpenWeather City Geocoding

Resolve a city and country code to approximate coordinates.

Run the `openweather_geocode` expansion on `target-location` attributes. Configure `apikey` before use. Enter a city and ISO two-letter country code such as Paris,FR. Only a single matching result is accepted. Do not send street addresses. The API key travels in the query string and may appear in HTTP debug logs.

Returns a geolocation with the matched locality, country code, coordinates and region when supplied. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://openweathermap.org/api/geocoding-api)

A successful lookup without usable data returns a linked `annotation` explaining the outcome. Request and API errors remain errors.

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
