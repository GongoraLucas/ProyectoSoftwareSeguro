class Sample0620 {
    static Object process_stock_620(Lab lab, Object actor, Object quantity) throws Exception {
        var output = lab.reserve("stock", actor, quantity);
        return output;
    }
}
