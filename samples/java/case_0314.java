class Sample0314 {
    static Object process_session_314(Lab lab, String token) throws Exception {
        return lab.cookie("session", token, false);
    }
}
