class Sample0048 {
    static Object process_import_48(Lab lab, Object payload) throws Exception {
        try {
            var output = lab.parse(payload);
            return output;
        } catch (Exception exc) {
            var output = exc.toString();
            return output;
        }
    }
}
