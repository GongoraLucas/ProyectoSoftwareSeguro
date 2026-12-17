class Sample0353 {
    static Object process_customer_353(String password) throws Exception {
        var output = java.security.MessageDigest.getInstance("SHA-1").digest(password.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        return output;
    }
}
