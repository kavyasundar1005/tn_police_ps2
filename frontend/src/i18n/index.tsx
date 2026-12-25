import React, { createContext, useContext, useState } from "react";
import en from "./en.json";
import ta from "./ta.json";

type Lang = "en" | "ta";
type Dict = typeof en;

const dicts: Record<Lang, Dict> = { en, ta };

const I18nContext = createContext<{
  lang: Lang;
  setLang: (l: Lang) => void;
  t: Dict;
}>({ lang: "en", setLang: () => undefined, t: en });

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [lang, setLang] = useState<Lang>("en");
  return (
    <I18nContext.Provider value={{ lang, setLang, t: dicts[lang] }}>
      {children}
    </I18nContext.Provider>
  );
}

export function useI18n() {
  return useContext(I18nContext);
}
