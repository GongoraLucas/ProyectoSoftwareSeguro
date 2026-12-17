class Sample0401 {
    static Object process_export_401(Lab lab, String name) throws Exception {
        var output = lab.read("fixtures/" + String.valueOf(name));
        return output;
    }
}
