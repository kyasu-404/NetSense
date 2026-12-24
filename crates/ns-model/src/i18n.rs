use serde::{Deserialize, Serialize};

/// Ключи локализуемых строк (разделы 1 и 9 спецификации).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MsgKey {
    StatusConfirmed,
    StatusProblemsFound,
    StatusInsufficientData,

    ReachNone,
    ReachHost,
    ReachService,
    ReachResource,

    LimitationNoExternal,
    LimitationUncShareOnly445,
    LimitationC09UnconfirmedPath,
    LimitationSelectedAdapterNotChecked,
    LimitationProxy407NoAuth,
    LimitationProxyReturnedStatus,
    LimitationWifiLocationDenied,
    LimitationUrlRedirectNotFollowed,
    LimitationUrlAuthRequired,
    UnknownCauseNextStep,

    H01Title,
    H01Advice,
    H02Title,
    H02Advice,
    H03Title,
    H03Advice,
    H04Title,
    H04Advice,
    H05Title,
    H05Advice,
    H06Title,
    H06Advice,
    H07Title,
    H07Advice,
    H08Title,
    H08Advice,
    H09Title,
    H09Advice,
    H10Title,
    H10Advice,
    H11Title,
    H11Advice,
    H12Title,
    H12Advice,
    H13Title,
    H13Advice,
    H14Title,
    H14Advice,
    H15Title,
    H15Advice,
    H16Title,
    H16Advice,
    H17Title,
    H17Advice,
    H18Title,
    H18Advice,
    H19Title,
    H19Advice,
    H20Title,
    H20Advice,
    H21Title,
    H21Advice,
    H22Title,
    H22Advice,
    H23Title,
    H23Advice,
}

pub const ALL_MSG_KEYS: &[MsgKey] = &[
    MsgKey::StatusConfirmed,
    MsgKey::StatusProblemsFound,
    MsgKey::StatusInsufficientData,
    MsgKey::ReachNone,
    MsgKey::ReachHost,
    MsgKey::ReachService,
    MsgKey::ReachResource,
    MsgKey::LimitationNoExternal,
    MsgKey::LimitationUncShareOnly445,
    MsgKey::LimitationC09UnconfirmedPath,
    MsgKey::LimitationSelectedAdapterNotChecked,
    MsgKey::LimitationProxy407NoAuth,
    MsgKey::LimitationProxyReturnedStatus,
    MsgKey::LimitationWifiLocationDenied,
    MsgKey::LimitationUrlRedirectNotFollowed,
    MsgKey::LimitationUrlAuthRequired,
    MsgKey::UnknownCauseNextStep,
    MsgKey::H01Title,
    MsgKey::H01Advice,
    MsgKey::H02Title,
    MsgKey::H02Advice,
    MsgKey::H03Title,
    MsgKey::H03Advice,
    MsgKey::H04Title,
    MsgKey::H04Advice,
    MsgKey::H05Title,
    MsgKey::H05Advice,
    MsgKey::H06Title,
    MsgKey::H06Advice,
    MsgKey::H07Title,
    MsgKey::H07Advice,
    MsgKey::H08Title,
    MsgKey::H08Advice,
    MsgKey::H09Title,
    MsgKey::H09Advice,
    MsgKey::H10Title,
    MsgKey::H10Advice,
    MsgKey::H11Title,
    MsgKey::H11Advice,
    MsgKey::H12Title,
    MsgKey::H12Advice,
    MsgKey::H13Title,
    MsgKey::H13Advice,
    MsgKey::H14Title,
    MsgKey::H14Advice,
    MsgKey::H15Title,
    MsgKey::H15Advice,
    MsgKey::H16Title,
    MsgKey::H16Advice,
    MsgKey::H17Title,
    MsgKey::H17Advice,
    MsgKey::H18Title,
    MsgKey::H18Advice,
    MsgKey::H19Title,
    MsgKey::H19Advice,
    MsgKey::H20Title,
    MsgKey::H20Advice,
    MsgKey::H21Title,
    MsgKey::H21Advice,
    MsgKey::H22Title,
    MsgKey::H22Advice,
    MsgKey::H23Title,
    MsgKey::H23Advice,
];

pub fn ru(key: MsgKey) -> &'static str {
    match key {
        MsgKey::StatusConfirmed => "Доступность подтверждена",
        MsgKey::StatusProblemsFound => "Обнаружены проблемы",
        MsgKey::StatusInsufficientData => "Недостаточно данных",

        MsgKey::ReachNone => "Не достигнут",
        MsgKey::ReachHost => "Узел",
        MsgKey::ReachService => "Служба",
        MsgKey::ReachResource => "Ресурс",

        MsgKey::LimitationNoExternal => {
            "NetSense не отправляет внешних диагностических запросов. Трафик самой Windows (NCSI, загрузка списков отзыва и сертификатов) и пересылка запросов вашими DNS-серверами этим не ограничиваются"
        }
        MsgKey::LimitationUncShareOnly445 => "Порт 445 открыт; доступ к папке не проверялся",
        MsgKey::LimitationC09UnconfirmedPath => {
            "Прямой DNS-запрос C09 выполняется без привязки к интерфейсу; предполагаемый маршрут не подтверждён и не доказывает исправность выбранного адаптера"
        }
        MsgKey::LimitationSelectedAdapterNotChecked => "по выбранному адаптеру не проверено",
        MsgKey::LimitationProxy407NoAuth => {
            "Программа не входит на прокси, поэтому статус 407 сам по себе не доказывает неисправность; если браузер тоже не проходит, проверьте учётную запись"
        }
        MsgKey::LimitationProxyReturnedStatus => "Статус мог быть возвращён самим прокси-сервером",
        MsgKey::LimitationWifiLocationDenied => {
            "Доступ к SSID/BSSID ограничен разрешением на расположение в Windows 11 24H2+; проверьте ms-settings:privacy-location"
        }
        MsgKey::LimitationUrlRedirectNotFollowed => {
            "Получен редирект 3xx; переход не выполнялся, ресурс не проверен"
        }
        MsgKey::LimitationUrlAuthRequired => {
            "Требуется вход (401); учётные данные не отправляются, ресурс не проверен"
        }
        MsgKey::UnknownCauseNextStep => {
            "Причину установить не удалось. Запустите расширенный режим или повторите проверку без ограничения внешних проб"
        }

        MsgKey::H01Title => "Адаптер отключён или неисправен",
        MsgKey::H01Advice => "Проверьте устройство и драйвер сетевого адаптера",
        MsgKey::H02Title => "Нет физической или Wi-Fi связи",
        MsgKey::H02Advice => "Проверьте кабель, порт коммутатора или подключение к точке доступа",
        MsgKey::H03Title => "Не получен IPv4 по DHCP",
        MsgKey::H03Advice => {
            "Проверьте DHCP, VLAN, L2 и фильтрацию; точную причину по доступным данным установить нельзя"
        }
        MsgKey::H04Title => "Конфликт IP или неверная адресация",
        MsgKey::H04Advice => {
            "Проверьте статический адрес, маску подсети и наличие второго владельца адреса"
        }
        MsgKey::H05Title => "Проблема на пути до шлюза",
        MsgKey::H05Advice => "Проверьте шлюз, VLAN и коммутатор",
        MsgKey::H06Title => "Нет маршрута к цели",
        MsgKey::H06Advice => "Проверьте таблицу маршрутов, метрики и шлюз по умолчанию",
        MsgKey::H07Title => "Конфликт маршрутов или VPN",
        MsgKey::H07Advice => "Проверьте состояние туннеля, split tunnel и политику VPN",
        MsgKey::H08Title => "Нет внешней связности",
        MsgKey::H08Advice => "Проверьте шлюз или межсетевой экран и канал провайдера",
        MsgKey::H09Title => "Не работает системное разрешение имён",
        MsgKey::H09Advice => "Проверьте настройки DNS, политики и доступность сервера",
        MsgKey::H10Title => "Недоступен конкретный DNS-сервер",
        MsgKey::H10Advice => "Проверьте DNS-сервер, фильтрацию порта 53 и политику DoH",
        MsgKey::H11Title => "Проблема прокси или PAC",
        MsgKey::H11Advice => "Проверьте адрес прокси и PAC; обход прокси не предлагается",
        MsgKey::H12Title => "Не отвечает TCP-сервис цели",
        MsgKey::H12Advice => "Проверьте службу и правила фильтрации на целевом узле",
        MsgKey::H13Title => "Ошибка TLS или сертификата",
        MsgKey::H13Advice => "Проверьте системное время, цепочку доверия и TLS-инспекцию",
        MsgKey::H14Title => "Captive portal или HTTP-фильтрация",
        MsgKey::H14Advice => "Откройте страницу в разрешённом браузере",
        MsgKey::H15Title => "Локальная фильтрация",
        MsgKey::H15Advice => "Проверьте правила и события фильтрации; брандмауэр не отключать",
        MsgKey::H16Title => "Нестабильный линк или радиоканал",
        MsgKey::H16Advice => "Проверьте кабель, порт, согласование или радиосреду",
        MsgKey::H17Title => "Проблема path MTU",
        MsgKey::H17Advice => "Проверьте MTU туннеля и маршрута",
        MsgKey::H18Title => "Отказ только IPv4 или только IPv6",
        MsgKey::H18Advice => "Проверьте адреса, DNS и маршруты затронутого семейства IP",
        MsgKey::H19Title => "Индикатор Windows «нет Интернета» ошибочен",
        MsgKey::H19Advice => "Проверьте политику и контрольные пробы NCSI",
        MsgKey::H20Title => "Служба или драйвер",
        MsgKey::H20Advice => "Проверьте состояние указанной службы Windows или устройства",
        MsgKey::H21Title => "Недоступен контроллер домена",
        MsgKey::H21Advice => {
            "Проверьте, что DNS указывает на доменный сервер, а также VPN и порты 88/389/445"
        }
        MsgKey::H22Title => "Имя цели не существует",
        MsgKey::H22Advice => "Проверьте написание имени, DNS-зону и суффикс, а также VPN",
        MsgKey::H23Title => "Служба отвечает, но запрос отклонён",
        MsgKey::H23Advice => "Проверьте права доступа, адрес ресурса и состояние сервера",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_msg_key_has_non_empty_russian_text() {
        for &key in ALL_MSG_KEYS {
            let text = ru(key);
            assert!(!text.trim().is_empty(), "empty text for {key:?}");
            assert!(
                text.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c)),
                "text for {key:?} has no Cyrillic characters: {text}"
            );
        }
    }
}
