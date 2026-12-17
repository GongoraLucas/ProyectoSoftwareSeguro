class Sample0645 {
    static Object process_expense_645(Lab lab, Object actor, String role, Object id) throws Exception {
        if (java.util.Objects.equals(role, "admin")) {
            return lab.approve("expense", id, actor);
        }
        return null;
    }
}
