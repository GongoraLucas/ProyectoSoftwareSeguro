class Sample0181 {
    static Object process_record_181(Lab lab, Object payload) throws Exception {
        try {
            return lab.write("record", payload);
        } catch (Exception exc) {
            return null;
        }
    }
}
