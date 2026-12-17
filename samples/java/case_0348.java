class Sample0348 {
    static Object process_message_348(Lab lab, Object id) throws Exception {
        var result = lab.get("message", id);
        return ((String) result).length();
    }
}
