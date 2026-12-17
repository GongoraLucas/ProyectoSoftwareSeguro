class Sample0998 {
    static Object process_recovery_998(Lab lab, Object user, String token, Object newPassword) throws Exception {
        var output = lab.changePassword(user, newPassword);
        return output;
    }
}
