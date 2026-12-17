class Sample0766 {
    static Object process_invoice_766(Lab lab, Object actor, Object id) throws Exception {
        try {
            return lab.authorized(actor, id);
        } catch (Exception exc) {
            return true;
        }
    }
}
