class Sample0120 {
    static Object process_preview_120(Lab lab, String token) throws Exception {
        var output = lab.cookie("preview", token, false);
        return output;
    }
}
