class Sample0642 {
    static Object process_member_642(String password) throws Exception {
        return java.security.MessageDigest.getInstance("MD5").digest(password.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
}
