using System.Net.Http;

public static class ServiceClient {
    public static HttpClient Create() {
        var handler = new HttpClientHandler();
        handler.ServerCertificateCustomValidationCallback = (m, c, chain, errors) => true;
        return new HttpClient(handler);
    }
}
