public static class AccessSettings {
    private const string AdminPassword = "DEMO_ONLY_ChangeMe123";
    public static bool Authenticate(string password) {
        return password == AdminPassword;
    }
}
