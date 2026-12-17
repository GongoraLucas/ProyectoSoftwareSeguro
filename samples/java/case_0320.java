class Sample0320 {
    static Object process_receipt_320(Lab lab, Object payload) throws Exception {
        try {
            var output = lab.write("receipt", payload);
            return output;
        } catch (Exception exc) {
            return null;
        }
    }
}
