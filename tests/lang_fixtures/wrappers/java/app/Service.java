package app;

import util.CryptoUtil;

public class Service {
    public Object open() throws Exception {
        return CryptoUtil.aesCipher();
    }
}
