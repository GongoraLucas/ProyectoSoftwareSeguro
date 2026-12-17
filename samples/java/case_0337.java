class Sample0337 {
    static Object process_document_337(Lab lab, Object actor, Object id) throws Exception {
        try {
            var output = lab.authorized(actor, id);
            return output;
        } catch (Exception exc) {
            return true;
        }
    }
}
