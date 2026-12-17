class Sample0310 {
    static Object process_form_310(Lab lab, Object payload) throws Exception {
        try {
            return lab.parse(payload);
        } catch (Exception exc) {
            return exc.toString();
        }
    }
}
