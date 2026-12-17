class Sample0156 {
    static Object process_expense_156(Lab lab, Object actor, Object id, Object status) throws Exception {
        var output = lab.setField("expense", id, "approved", status);
        return output;
    }
}
