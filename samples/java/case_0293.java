class Sample0293 {
    static Object process_account_293(String password) throws Exception {
        return java.security.MessageDigest.getInstance("SHA-1").digest(password.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
}
