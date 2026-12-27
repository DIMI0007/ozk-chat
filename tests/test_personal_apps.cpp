#include "../src/twitch_chat.hpp"
#include "../src/youtube_chat.hpp"
#include "../src/traffic.hpp"
#include <QCoreApplication>
#include <QTemporaryDir>
#include <QFile>
#include <iostream>
#include <cstdlib>
static void require(bool ok,const char* reason){if(!ok){std::cerr<<reason<<'\n';std::exit(1);}}
namespace sc {
// Exercise the actual timers and response handling without making network requests.
struct YouTubeScenario {
    static void run(const QString& path){
        YouTubeChat chat(path);
        require(chat.signedIn()&&chat.expiry_.isActive(),"Hidden dock did not schedule saved token renewal");
        chat.setVisible(true);
        chat.setStreamActive(true);
        require(chat.search_.isActive()&&chat.search_.interval()==10000,"First search is not delayed by ten seconds");
        chat.search_.stop();
        chat.chatId_="chat";chat.videoId_="video";chat.fallback_=true;
        const quint64 session=chat.session_;
        const QJsonObject page{{"items",QJsonArray{}},{"nextPageToken","page1"}};
        chat.handlePoll(session,200,page);
        require(chat.ready()&&chat.fallbackTimer_.isActive(),"Initial fallback poll did not connect");
        chat.handlePoll(session,0,{});
        require(!chat.ready()&&chat.fallbackTimer_.interval()==30000,"Network failure left send enabled");
        chat.handlePoll(session,200,page);
        require(chat.ready()&&chat.status().contains("API"),"Successful fallback retry left stale status");
        chat.handlePoll(session,429,{});
        require(!chat.ready()&&chat.fallbackTimer_.interval()==120000,"Temporary limit did not suspend delivery");
        chat.handlePoll(session,200,page);
        const QJsonObject ended{{"error",QJsonObject{{"errors",QJsonArray{QJsonObject{{"reason","liveChatEnded"}}}}}}};
        chat.handlePoll(session,403,ended);
        require(!chat.ready()&&chat.chatId_.isEmpty()&&chat.pageToken_.isEmpty()&&chat.search_.isActive(),
                "Ended chat left active identifiers or failed to restart discovery");
        chat.search_.stop();
        chat.chatId_="chat";chat.videoId_="video";chat.fallback_=true;chat.fallbackPending_=true;
        chat.handlePoll(session,200,page);
        require(!chat.ready()&&chat.fallbackPending_&&chat.pageToken_.isEmpty(),"Late response corrupted a new request for the same chat");
        chat.handlePoll(chat.session_,200,page);
        chat.viewerTimer_.start();chat.watchdog_.start();
        chat.setStreamActive(false);
        require(!chat.ready()&&chat.chatId_.isEmpty()&&chat.videoId_.isEmpty()&&chat.pageToken_.isEmpty()&&
                !chat.viewerTimer_.isActive()&&!chat.watchdog_.isActive()&&!chat.fallbackTimer_.isActive()&&!chat.search_.isActive(),
                "Stopping OBS stream did not stop the previous session");
        chat.setStreamActive(true);
        require(chat.search_.isActive()&&chat.signedIn(),"Rapid restart reused an obsolete chat or lost the account");
        chat.setVisible(false);
        require(!chat.search_.isActive()&&chat.expiry_.isActive(),"Hiding the dock cancelled token renewal");
        chat.signOut();
        require(!chat.expiry_.isActive()&&!chat.signedIn(),"Sign-out left background renewal enabled");
    }
};
}
int main(int argc,char** argv){
    QCoreApplication app(argc,argv);QTemporaryDir dir;require(dir.isValid(),"Temporary folder unavailable");
    const auto twPath=dir.filePath("twitch.dat"),ytPath=dir.filePath("youtube.dat");
    sc::TwitchChat twitch(twPath);sc::YouTubeChat youtube(ytPath);
    require(!twitch.configured()&&!youtube.configured(),"Shared app credentials were preconfigured");
    twitch.signIn();youtube.signIn();QCoreApplication::processEvents();
    require(sc::traffic::sent.load()==0&&sc::traffic::received.load()==0,"Missing credentials started network login");
    require(twitch.configure("testpersonalclient12345"),"Twitch app rejected");
    require(youtube.configure("test-personal.apps.googleusercontent.com","TEST-PERSONAL-SECRET"),"Google desktop app rejected");
    require(!twitch.configure("bad id\n")&&!youtube.configure("wrong-client","secret"),"Invalid app accepted");
    require(twitch.configured()&&youtube.configured()&&!youtube.signedIn(),"Saving app unexpectedly signed in");
    twitch.signOut();youtube.signOut();
    sc::TwitchChat restoredTw(twPath);sc::YouTubeChat restoredYt(ytPath);
    require(restoredTw.clientId()=="testpersonalclient12345"&&restoredYt.clientSecret()=="TEST-PERSONAL-SECRET","Sign-out lost personal application settings");
    QFile encrypted(ytPath);require(encrypted.open(QIODevice::ReadOnly)&&!encrypted.readAll().contains("TEST-PERSONAL-SECRET"),"Google Client Secret stored unencrypted");
    encrypted.close();
    sc::SecureStore twVault(twPath),ytVault(ytPath);
    auto tw=twVault.load();tw["access_token"]="old-token";tw["refresh_token"]="old-refresh";require(twVault.save(tw),"Cannot seed Twitch token fixture");
    auto yt=ytVault.load();yt["access_token"]="old-token";yt["refresh_token"]="old-refresh";require(ytVault.save(yt),"Cannot seed Google token fixture");
    sc::TwitchChat changedTw(twPath);sc::YouTubeChat changedYt(ytPath);
    require(changedTw.configure("newpersonalclient12345")&&changedYt.configure("new-personal.apps.googleusercontent.com","NEW-PERSONAL-SECRET"),"App switch failed");
    require(!twVault.load().contains("access_token")&&!ytVault.load().contains("refresh_token")&&!changedYt.signedIn(),"App switch reused another application's token");
    const auto recoveryPath=dir.filePath("youtube-recovery.dat");
    yt["expires_at"]=double(QDateTime::currentSecsSinceEpoch()+3600);
    require(sc::SecureStore(recoveryPath).save(yt),"Cannot seed recovery fixture");
    sc::YouTubeScenario::run(recoveryPath);
    require(sc::traffic::sent.load()==0,"Offline lifecycle test made an unexpected request");
    std::cout<<"Personal Twitch/YouTube credentials, no shared defaults, DPAPI, sign-out and app-switch isolation passed\n";
}
