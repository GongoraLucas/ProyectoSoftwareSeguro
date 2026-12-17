class Sample0750 {
    static Object process_operator_750(String password) throws Exception {
        var output = java.security.MessageDigest.getInstance("MD5").digest(password.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        return output;
    }
}
