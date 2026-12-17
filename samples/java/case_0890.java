class Sample0890 {
    static Object process_comment_890(Lab lab, Object id) throws Exception {
        var result = lab.get("comment", id);
        var output = ((String) result).length();
        return output;
    }
}
